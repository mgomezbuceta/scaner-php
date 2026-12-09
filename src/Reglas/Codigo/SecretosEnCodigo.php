<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class SecretosEnCodigo extends ReglaBase
{
    private const PATRON_CLAVE = '/^(db_?)?(pass(word|wd)?|secret|secret_?key|client_?secret|api_?key|apikey|api_?token|access_?token|auth_?token|private_?key|salt|encryption_?key|app_?key|token)$/i';
    private const DIRECTORIOS_IGNORADOS = ['lang/', 'resources/lang/', 'resources/locales/', 'locales/', 'database/factories/', 'database/seeders/'];
    private const VALORES_INOFENSIVOS = ['password', 'secret', 'token', 'null', 'changeme', '__SALT__', 'your-api-key', 'xxx'];

    public function id(): string
    {
        return 'SECRETO_EN_CODIGO';
    }

    public function titulo(): string
    {
        return 'Credencial o secreto escrito en el código';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        foreach (self::DIRECTORIOS_IGNORADOS as $dir) {
            if (str_starts_with($ctx->fichero, $dir)) {
                return;
            }
        }
        $clave = null;
        $valor = null;
        if ($nodo instanceof Node\ArrayItem && $nodo->key instanceof Node\Scalar\String_) {
            [$clave, $valor] = [$nodo->key->value, $nodo->value];
        } elseif ($nodo instanceof Expr\Assign && $nodo->var instanceof Expr\Variable && is_string($nodo->var->name)) {
            [$clave, $valor] = [$nodo->var->name, $nodo->expr];
        } elseif ($nodo instanceof Node\Const_) {
            [$clave, $valor] = [$nodo->name->toString(), $nodo->value];
        } elseif ($nodo instanceof Node\PropertyItem && $nodo->default !== null) {
            [$clave, $valor] = [$nodo->name->toString(), $nodo->default];
        }
        if ($clave === null || !$valor instanceof Node\Scalar\String_ || !preg_match(self::PATRON_CLAVE, $clave)) {
            return;
        }
        $texto = $valor->value;
        // Mensajes de interfaz, rutas, nombres de campo y valores de ejemplo no son secretos.
        if (strlen($texto) < 6 || preg_match('/\s/', $texto) || in_array(strtolower($texto), array_map('strtolower', self::VALORES_INOFENSIVOS), true)
            || preg_match('/^[a-z_]+$/', $texto) || str_starts_with($texto, '/') || str_contains($texto, '{{')
            || $this->pareceReglaValidacion($texto)) {
            return;
        }
        $ignorado = $ctx->proyecto->ignoradoPorGit($ctx->fichero);
        $ctx->reportar($this, $ignorado ? Severidad::BAJA : Severidad::ALTA, $nodo,
            $ignorado
                ? "El valor de '{$clave}' está escrito en un fichero ignorado por git (aceptable en local, revisa que no se copie a producción)."
                : "El valor de '{$clave}' está escrito en el código y, previsiblemente, versionado.",
            'Muévelo a una variable de entorno (env()/.env) o a un gestor de secretos, y rota la credencial si ya se publicó.');
    }

    /** 'required|string|min:8', 'confirmed', 'nullable|max:255'... */
    private function pareceReglaValidacion(string $texto): bool
    {
        return preg_match('/^(bail|required|nullable|sometimes|present|filled|string|confirmed|email|min:|max:|size:|between:|current_password|password[.:])/i', $texto) === 1
            || (str_contains($texto, '|') && preg_match('/(^|\|)(required|nullable|string|min:\d|max:\d|confirmed)/i', $texto) === 1);
    }
}
