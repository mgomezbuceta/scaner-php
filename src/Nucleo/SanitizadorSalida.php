<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/**
 * Neutraliza controles de terminal y redacta credenciales reconocibles antes de exportar texto.
 * No sustituye a la decisión principal de no incluir fragmentos de código fuente.
 */
final class SanitizadorSalida
{
    public static function texto(string $valor): string
    {
        // Evita ANSI, C0/C1 y controles bidireccionales que permiten falsificar la salida.
        // Con UTF-8 válido hay que filtrar caracteres, no bytes: 0x80-0x9F también forma parte de Á, É, Ñ o —.
        if (preg_match('//u', $valor)) {
            $valor = preg_replace('/[\\x{00}-\\x{1F}\\x{7F}-\\x{9F}\\x{061C}\\x{200E}\\x{200F}\\x{202A}-\\x{202E}\\x{2066}-\\x{2069}]/u', '', $valor) ?? $valor;
        } else {
            $valor = preg_replace('/[\\x00-\\x1F\\x7F-\\x9F]/', '', $valor) ?? $valor;
        }

        // Cabeceras de autenticación y valores asignados, incluidos valores entrecomillados con espacios.
        $valor = preg_replace('/(?i)\\b(authorization\\s*:\\s*(?:bearer|basic)\\s+)\\S+/', '$1[REDACTADO]', $valor) ?? $valor;
        $claves = 'password|passwd|pwd|secret(?:[_-]?key)?|aws[_-]?secret[_-]?access[_-]?key|stripe[_-]?secret[_-]?key|client[_-]?secret|smtp[_-]?(?:password|pass)|mailer[_-]?dsn|database[_-]?url|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|security[_-]?salt|app[_-]?(?:key|secret)|db[_-]?password|ldap[_-]?password|encryption[_-]?key|signing[_-]?key|token|credential';
        $patronAsignacion = "~(?i)([\\x22']?(?:{$claves})[\\x22']?\\s*[:=]\\s*)(\\x22[^\\x22\\r\\n]*\\x22|'[^'\\r\\n]*'|[^\\s,;&]+)~";
        $valor = preg_replace($patronAsignacion, '$1[REDACTADO]', $valor) ?? $valor;

        // Secretos reconocibles por formato, aunque no estén asociados a una clave descriptiva.
        $valor = preg_replace('/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\\s\\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/', '[CLAVE_PRIVADA_REDACTADA]', $valor) ?? $valor;
        $valor = preg_replace('/\\beyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\b/', '[JWT_REDACTADO]', $valor) ?? $valor;
        $valor = preg_replace('/\\b(https?|mysql|mysqli|postgres(?:ql)?|pgsql|redis|mongodb|amqps?):\\/\\/[^\\/\\s:@]+:[^\\/\\s@]+@/i', '$1://[REDACTADO]@', $valor) ?? $valor;
        $valor = preg_replace('/\\b(AKIA[0-9A-Z]{16})\\b/', '[REDACTADO_AWS_KEY]', $valor) ?? $valor;
        $valor = preg_replace('/\\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\\b/', '[REDACTADO_TOKEN]', $valor) ?? $valor;
        $valor = preg_replace('/\\b(xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,})\\b/', '[REDACTADO_TOKEN]', $valor) ?? $valor;

        return $valor;
    }
}
