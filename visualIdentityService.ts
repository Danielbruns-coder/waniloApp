export interface ValidatedVisualImage {
  dataUrl: string;
  mimeType: 'image/png' | 'image/jpeg';
  width: number;
  height: number;
  byteSize: number;
}

export const DEFAULT_MAX_VISUAL_ASSET_BYTES = 3 * 1024 * 1024; // 3 Mo

export function getMaxVisualAssetBytes(): number {
  const raw = Number(process.env.GESIMMO_MAX_VISUAL_ASSET_BYTES);
  if (Number.isFinite(raw) && raw >= 262144 && raw <= 15 * 1024 * 1024) {
    return Math.floor(raw);
  }
  return DEFAULT_MAX_VISUAL_ASSET_BYTES;
}

function parsePngDimensions(buf: Buffer): { width: number; height: number } | null {
  if (buf.length < 24) return null;
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  for (let i = 0; i < sig.length; i++) {
    if (buf[i] !== sig[i]) return null;
  }
  if (buf.toString('ascii', 12, 16) !== 'IHDR') return null;
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  if (width < 1 || height < 1 || width > 10000 || height > 10000) return null;
  return { width, height };
}

function parseJpegDimensions(buf: Buffer): { width: number; height: number } | null {
  if (buf.length < 16) return null;
  if (buf[0] !== 0xff || buf[1] !== 0xd8 || buf[2] !== 0xff) return null;

  let offset = 2;
  const sofMarkers = new Set([
    0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7,
    0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf,
  ]);

  while (offset < buf.length - 1) {
    if (buf[offset] !== 0xff) {
      offset++;
      continue;
    }
    while (offset < buf.length && buf[offset] === 0xff) {
      offset++;
    }
    if (offset >= buf.length) break;
    const marker = buf[offset];
    offset++;

    if (marker === 0xd9 || marker === 0xda) {
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }
    if (offset + 2 > buf.length) break;
    const segmentLength = buf.readUInt16BE(offset);
    if (segmentLength < 2 || offset + segmentLength > buf.length) {
      break;
    }
    if (sofMarkers.has(marker)) {
      if (segmentLength < 7 || offset + 7 > buf.length) return null;
      const height = buf.readUInt16BE(offset + 3);
      const width = buf.readUInt16BE(offset + 5);
      if (width < 1 || height < 1 || width > 10000 || height > 10000) return null;
      return { width, height };
    }
    offset += segmentLength;
  }

  return null;
}

export function validateAndNormalizeVisualImage(rawInput: unknown): ValidatedVisualImage {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    throw new Error('Aucune image fournie.');
  }

  const trimmed = rawInput.trim();
  const match = trimmed.match(/^data:image\/(png|jpeg|jpg);base64,([A-Za-z0-9+/=\r\n]+)$/i);
  if (!match) {
    throw new Error('Format de fichier non autorisé. Seuls les fichiers PNG, JPG et JPEG valides sont acceptés.');
  }

  const declaredSubtype = match[1].toLowerCase();
  const cleanB64 = match[2].replace(/\s+/g, '');
  const buf = Buffer.from(cleanB64, 'base64');

  if (!buf || buf.length === 0) {
    throw new Error('Le fichier image est vide ou corrompu.');
  }

  const maxBytes = getMaxVisualAssetBytes();
  if (buf.length > maxBytes) {
    const maxMb = (maxBytes / (1024 * 1024)).toFixed(1).replace('.0', '');
    throw new Error(`L'image dépasse la taille maximale autorisée (${maxMb} Mo).`);
  }

  const pngDims = parsePngDimensions(buf);
  if (pngDims) {
    if (declaredSubtype !== 'png') {
      throw new Error("Le contenu du fichier (PNG) ne correspond pas à l'en-tête déclaré.");
    }
    return {
      dataUrl: `data:image/png;base64,${buf.toString('base64')}`,
      mimeType: 'image/png',
      width: pngDims.width,
      height: pngDims.height,
      byteSize: buf.length,
    };
  }

  const jpegDims = parseJpegDimensions(buf);
  if (jpegDims) {
    if (declaredSubtype !== 'jpeg' && declaredSubtype !== 'jpg') {
      throw new Error("Le contenu du fichier (JPEG) ne correspond pas à l'en-tête déclaré.");
    }
    return {
      dataUrl: `data:image/jpeg;base64,${buf.toString('base64')}`,
      mimeType: 'image/jpeg',
      width: jpegDims.width,
      height: jpegDims.height,
      byteSize: buf.length,
    };
  }

  throw new Error('Fichier rejeté : signature binaire PNG ou JPEG invalide ou fichier potentiellement altéré.');
}
