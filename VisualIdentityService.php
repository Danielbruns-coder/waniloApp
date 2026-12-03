<?php
/**
 * Service de validation et d'optimisation serveur pour la signature et le cachet numériques.
 * Compatible PHP 7.3+ / PHP 8+ (hébergement mutualisé LWS).
 * - Vérification stricte de la taille maximale configurable (3 Mo par défaut)
 * - Vérification réelle des octets magiques, getimagesizefromstring() et finfo
 * - Rejet des fichiers SVG, HTML, scripts déguisés ou extensions falsifiées
 * - Optimisation proportionnelle via GD (si disponible et image > 1600px) en préservant intégralement la transparence PNG
 */

class VisualIdentityService
{
    /** @var array */
    private $config;

    private const DEFAULT_MAX_BYTES = 3145728; // 3 Mo
    private const MAX_DIMENSION = 1600;

    public function __construct(array $config = [])
    {
        $this->config = $config;
    }

    public function getMaxAssetBytes(): int
    {
        $raw = isset($this->config['MAX_VISUAL_ASSET_BYTES']) ? (int)$this->config['MAX_VISUAL_ASSET_BYTES'] : self::DEFAULT_MAX_BYTES;
        if ($raw >= 262144 && $raw <= 15728640) {
            return $raw;
        }
        return self::DEFAULT_MAX_BYTES;
    }

    /**
     * Valide et normalise une image encodée en Data URL (PNG/JPG/JPEG uniquement).
     * Retourne ['dataUrl' => ..., 'mimeType' => ..., 'width' => ..., 'height' => ..., 'byteSize' => ...]
     *
     * @param mixed $rawInput
     * @return array
     */
    public function validateAndNormalizeVisualImage($rawInput): array
    {
        if (!is_string($rawInput) || trim($rawInput) === '') {
            throw new InvalidArgumentException('Aucune image fournie.');
        }

        $trimmed = trim($rawInput);
        if (!preg_match('/^data:image\/(png|jpeg|jpg);base64,([A-Za-z0-9+\/=\r\n]+)$/i', $trimmed, $matches)) {
            throw new InvalidArgumentException('Format de fichier non autorisé. Seuls les fichiers PNG, JPG et JPEG valides sont acceptés.');
        }

        $declaredSubtype = strtolower($matches[1]);
        $cleanB64 = preg_replace('/\s+/', '', $matches[2]);
        $binary = base64_decode($cleanB64, true);

        if ($binary === false || $binary === '') {
            throw new InvalidArgumentException('Le fichier image est vide ou corrompu.');
        }

        $maxBytes = $this->getMaxAssetBytes();
        if (strlen($binary) > $maxBytes) {
            $maxMb = rtrim(rtrim(number_format($maxBytes / 1048576, 1, '.', ''), '0'), '.');
            throw new InvalidArgumentException("L'image dépasse la taille maximale autorisée ({$maxMb} Mo).");
        }

        // Vérification réelle des octets magiques
        $isPngMagic = substr($binary, 0, 8) === "\x89PNG\r\n\x1a\n";
        $isJpegMagic = substr($binary, 0, 3) === "\xFF\xD8\xFF";
        if (!$isPngMagic && !$isJpegMagic) {
            throw new InvalidArgumentException('Signature binaire invalide : le fichier n\'est ni un PNG ni un JPEG authentique.');
        }

        // Vérification réelle du contenu image via getimagesizefromstring
        $imgInfo = @getimagesizefromstring($binary);
        if ($imgInfo === false || empty($imgInfo[0]) || empty($imgInfo[1]) || empty($imgInfo[2])) {
            throw new InvalidArgumentException('Le contenu du fichier ne correspond pas à une image valide.');
        }

        $width = (int)$imgInfo[0];
        $height = (int)$imgInfo[1];
        $imageType = (int)$imgInfo[2];

        if ($width < 1 || $height < 1 || $width > 10000 || $height > 10000) {
            throw new InvalidArgumentException('Dimensions d\'image invalides.');
        }

        if ($imageType !== IMAGETYPE_PNG && $imageType !== IMAGETYPE_JPEG) {
            throw new InvalidArgumentException('Type MIME réel non autorisé. Seuls PNG et JPEG sont acceptés.');
        }

        if ($imageType === IMAGETYPE_PNG && (!$isPngMagic || $declaredSubtype !== 'png')) {
            throw new InvalidArgumentException('Incohérence détectée entre l\'en-tête déclaré et le contenu réel PNG.');
        }
        if ($imageType === IMAGETYPE_JPEG && (!$isJpegMagic || ($declaredSubtype !== 'jpeg' && $declaredSubtype !== 'jpg'))) {
            throw new InvalidArgumentException('Incohérence détectée entre l\'en-tête déclaré et le contenu réel JPEG.');
        }

        // Vérification supplémentaire via finfo si l'extension fileinfo est active sur l'hébergement
        if (class_exists('finfo')) {
            try {
                $finfo = new finfo(FILEINFO_MIME_TYPE);
                $detectedMime = $finfo->buffer($binary);
                $allowedMimes = ['image/png', 'image/jpeg'];
                if ($detectedMime && !in_array($detectedMime, $allowedMimes, true)) {
                    throw new InvalidArgumentException('Type MIME réel rejeté par le serveur.');
                }
            } catch (InvalidArgumentException $e) {
                throw $e;
            } catch (\Throwable $e) {
                // Ignorer si finfo indisponible dans l'environnement
            }
        }

        $canonicalMime = ($imageType === IMAGETYPE_PNG) ? 'image/png' : 'image/jpeg';

        // Optimisation optionnelle sans perte de qualité ni perte de transparence si l'image dépasse 1600px
        if (($width > self::MAX_DIMENSION || $height > self::MAX_DIMENSION) && function_exists('imagecreatefromstring')) {
            $optimized = $this->resizePreservingTransparency($binary, $imageType, $width, $height);
            if ($optimized !== null && strlen($optimized['binary']) > 0 && strlen($optimized['binary']) <= $maxBytes) {
                $binary = $optimized['binary'];
                $width = $optimized['width'];
                $height = $optimized['height'];
            }
        }

        return [
            'dataUrl' => 'data:' . $canonicalMime . ';base64,' . base64_encode($binary),
            'mimeType' => $canonicalMime,
            'width' => $width,
            'height' => $height,
            'byteSize' => strlen($binary),
        ];
    }

    /**
     * Redimensionne proportionnellement l'image si elle dépasse MAX_DIMENSION
     * en préservant strictement le canal alpha des PNG (jamais de fond blanc forcé).
     */
    private function resizePreservingTransparency(string $binary, int $imageType, int $origW, int $origH): ?array
    {
        if (!function_exists('imagecreatefromstring') || !function_exists('imagecreatetruecolor')) {
            return null;
        }

        $src = @imagecreatefromstring($binary);
        if (!$src) {
            return null;
        }

        try {
            $scale = min(self::MAX_DIMENSION / max(1, $origW), self::MAX_DIMENSION / max(1, $origH));
            if ($scale >= 1) {
                imagedestroy($src);
                return null;
            }

            $newW = max(1, (int)round($origW * $scale));
            $newH = max(1, (int)round($origH * $scale));

            $dst = imagecreatetruecolor($newW, $newH);
            if (!$dst) {
                imagedestroy($src);
                return null;
            }

            if ($imageType === IMAGETYPE_PNG) {
                imagealphablending($dst, false);
                imagesavealpha($dst, true);
                $transparent = imagecolorallocatealpha($dst, 0, 0, 0, 127);
                imagefilledrectangle($dst, 0, 0, $newW, $newH, $transparent);
            }

            imagecopyresampled($dst, $src, 0, 0, 0, 0, $newW, $newH, $origW, $origH);

            ob_start();
            $ok = false;
            if ($imageType === IMAGETYPE_PNG && function_exists('imagepng')) {
                imagesavealpha($dst, true);
                $ok = imagepng($dst, null, 6);
            } elseif ($imageType === IMAGETYPE_JPEG && function_exists('imagejpeg')) {
                $ok = imagejpeg($dst, null, 90);
            }
            $outBinary = ob_get_clean();

            imagedestroy($dst);
            imagedestroy($src);

            if (!$ok || !is_string($outBinary) || $outBinary === '') {
                return null;
            }

            return [
                'binary' => $outBinary,
                'width' => $newW,
                'height' => $newH,
            ];
        } catch (\Throwable $e) {
            if (is_resource($src) || (class_exists('GdImage') && $src instanceof GdImage)) {
                @imagedestroy($src);
            }
            return null;
        }
    }
}
