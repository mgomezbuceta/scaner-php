<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class CriptografiaDebil extends ReglaBase
{
    private const HASH_DEBIL = ['md5', 'sha1', 'crc32'];
    private const ALEATORIO_DEBIL = ['rand', 'mt_rand', 'uniqid', 'lcg_value', 'str_shuffle', 'array_rand', 'shuffle'];
    private const NOMBRES_SENSIBLES = '/(token|secret|password|passwd|pass|clave|contrasena|nonce|otp|pin|pincode|codigo|code|salt|api_?key|reset|verif)/i';

    public function id(): string
    {
        return 'CRIPTOGRAFIA_DEBIL';
    }

    public function titulo(): string
    {
        return 'Criptografía o aleatoriedad débil';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $funcion = $this->funcion($nodo);

        // md5($password) / hash('md5', $password)
        $algoritmo = $funcion;
        $dato = $this->arg($nodo, 0);
        if ($funcion === 'hash' && ($a = $this->argPorNombre($nodo, 'algo', 0)) instanceof Node\Scalar\String_) {
            $algoritmo = strtolower($a->value);
            $dato = $this->argPorNombre($nodo, 'data', 1);
        }
        if (in_array($algoritmo, self::HASH_DEBIL, true) && $dato !== null && preg_match('/pass|contrase|clave|pwd/i', $this->nombreDe($dato))) {
            $ctx->reportar($this, Severidad::ALTA, $nodo,
                "Se usa {$algoritmo} para una contraseña.",
                'Usa password_hash()/password_verify() o Hash::make() (bcrypt/argon2).');
            return;
        }

        // $token = mt_rand() / uniqid()
        if (($nodo instanceof Expr\Assign || $nodo instanceof Expr\AssignOp) && $nodo->var instanceof Expr\Variable && is_string($nodo->var->name)
            && preg_match(self::NOMBRES_SENSIBLES, $nodo->var->name) && $this->usaAleatorioDebil($nodo->expr)) {
            $ctx->reportar($this, Severidad::MEDIA, $nodo,
                "'\${$nodo->var->name}' se genera con un generador no criptográfico (predecible).",
                'Usa random_bytes(), random_int() o Str::random() / Security::randomString().');
            return;
        }

        // Cifrados débiles en openssl_encrypt / mcrypt
        if (in_array($funcion, ['openssl_encrypt', 'openssl_decrypt'], true)
            && ($cifrado = $this->argPorNombre($nodo, 'cipher_algo', 1)) instanceof Node\Scalar\String_
            && preg_match('/ecb|^des|rc4|rc2|^bf/i', $cifrado->value)) {
            $ctx->reportar($this, Severidad::MEDIA, $nodo,
                "Cifrado débil '{$cifrado->value}'.",
                'Usa aes-256-gcm (o Crypt::encrypt / Security::encrypt del framework).');
        } elseif ($funcion !== null && str_starts_with($funcion, 'mcrypt_')) {
            $ctx->reportar($this, Severidad::MEDIA, $nodo, 'mcrypt está obsoleto y eliminado de PHP.', 'Usa openssl o sodium.');
        }
    }

    private function usaAleatorioDebil(Node $expr): bool
    {
        if (in_array($this->funcion($expr), self::ALEATORIO_DEBIL, true)) {
            return true;
        }
        foreach ($expr->getSubNodeNames() as $nombre) {
            $hijo = $expr->$nombre;
            foreach (is_array($hijo) ? $hijo : [$hijo] as $h) {
                if ($h instanceof Node && !$h instanceof Expr\Closure && $this->usaAleatorioDebil($h)) {
                    return true;
                }
            }
        }
        return false;
    }

    private function nombreDe(Node $expr): string
    {
        return match (true) {
            $expr instanceof Expr\Variable && is_string($expr->name) => $expr->name,
            $expr instanceof Expr\PropertyFetch && $expr->name instanceof Node\Identifier => $expr->name->toString(),
            $expr instanceof Expr\ArrayDimFetch && $expr->dim instanceof Node\Scalar\String_ => $expr->dim->value,
            $expr instanceof Expr\MethodCall || $expr instanceof Expr\FuncCall => implode(' ', array_map(
                fn (Node\Arg $a) => $this->nombreDe($a->value),
                array_filter($expr->args, fn ($a) => $a instanceof Node\Arg)
            )),
            $expr instanceof Node\Scalar\String_ => $expr->value,
            default => '',
        };
    }
}
