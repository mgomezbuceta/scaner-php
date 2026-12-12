<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/** Elimina controles de terminal y patrones habituales de secretos antes de exportar texto. */
final class SanitizadorSalida
{
    public static function texto(string $valor): string
    {
        // Evita ANSI, C0/C1, bidi y otros controles que permiten falsificar la salida.
        $valor = preg_replace('/[\\x00-\\x1F\\x7F-\\x9F]/', '', $valor) ?? $valor;
        if (preg_match('//u', $valor)) {
            $valor = preg_replace('/[\\x{202A}-\\x{202E}\\x{2066}-\\x{2069}]/u', '', $valor) ?? $valor;
        }
        $valor = preg_replace('/(?i)\\b(authorization\\s*:\\s*(?:bearer|basic)\\s+)\\S+/', '$1[REDACTADO]', $valor) ?? $valor;
        $valor = preg_replace('/(?i)\\b(password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|security[_-]?salt|app_key|db_password|ldap_password)(\\s*[=:]\\s*)([^\\s,;]+)/', '$1$2[REDACTADO]', $valor) ?? $valor;
        $valor = preg_replace('/\\b(AKIA[0-9A-Z]{16})\\b/', '[REDACTADO_AWS_KEY]', $valor) ?? $valor;
        $valor = preg_replace('/\\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\\b/', '[REDACTADO_TOKEN]', $valor) ?? $valor;
        return $valor;
    }
}
