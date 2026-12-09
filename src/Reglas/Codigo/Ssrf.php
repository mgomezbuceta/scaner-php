<?php
declare(strict_types=1);

namespace ScanerPhp\\Reglas\\Codigo;

use PhpParser\\Node;
use PhpParser\\Node\\Expr;
use ScanerPhp\\Analisis\\Contexto;
use ScanerPhp\\Analisis\\Nivel;
use ScanerPhp\\Nucleo\\Severidad;
use ScanerPhp\\Reglas\\ReglaBase;

final class Ssrf extends ReglaBase
{
    private const VERBOS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'send', 'request'];
    private const CLIENTES_HTTP = [
        'guzzlehttp\\client',
        'cake\\http\\client',
        'symfony\\component\\httpclient\\httpclient',
        'symfony\\component\\httpclient\\curlhttpclient',
        'symfony\\component\\httpclient\\nativehttpclient',
        'illuminate\\http\\client\\factory',
    ];

    public function id(): string
    {
        return 'SSRF';
    }

    public function titulo(): string
    {
        return 'Petición HTTP a una URL controlada por el usuario (SSRF)';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $url = null;
        $funcion = $this->funcion($nodo);
        if ($funcion === 'curl_init') {
            $url = $this->arg($nodo, 0);
        } elseif ($funcion === 'curl_setopt') {
            $opcion = $this->arg($nodo, 1);
            if ($opcion instanceof Expr\\ConstFetch && strcasecmp($opcion->name->toString(), 'CURLOPT_URL') === 0) {
                $url = $this->arg($nodo, 2);
            }
        } elseif ($funcion === 'curl_setopt_array') {
            $opciones = $this->arg($nodo, 1);
            if ($opciones instanceof Expr\\Array_) {
                foreach ($opciones->items as $item) {
                    if ($item instanceof Node\\ArrayItem
                        && $item->key instanceof Expr\\ConstFetch
                        && strcasecmp($item->key->name->toString(), 'CURLOPT_URL') === 0) {
                        // En arrays PHP prevalece la última aparición de una clave repetida.
                        $url = $item->value;
                    }
                }
            }
        } elseif (in_array($this->metodo($nodo), self::VERBOS, true) && $this->esClienteHttp($nodo)) {
            $metodo = $this->metodo($nodo);
            // Guzzle, CakePHP y Laravel get/post reciben la URL en el primer argumento.
            // request() de Guzzle, Symfony y Laravel recibe método + URL.
            $indice = $metodo === 'request' ? 1 : 0;
            $url = $this->arg($nodo, $indice);
        }

        if ($url !== null && $ctx->nivel($url) === Nivel::CONTAMINADO) {
            $ctx->reportar($this, Severidad::ALTA, $nodo,
                'Se hace una petición HTTP a una URL que procede de la petición del usuario.',
                'Valida el host contra una lista blanca y bloquea IPs internas (127.0.0.0/8, 10/8, 169.254.169.254...).');
        }
    }

    /**
     * Reconoce clientes por su clase real, no por el nombre de una variable como
     * $client o $http. Se admiten llamadas encadenadas desde facades/factories
     * y clientes construidos directamente en la expresión.
     */
    private function esClienteHttp(Node $nodo): bool
    {
        if (!$nodo instanceof Expr\\MethodCall && !$nodo instanceof Expr\\NullsafeMethodCall) {
            return $this->claseEstatica($nodo) === 'http';
        }

        $receptor = $nodo->var;
        while ($receptor instanceof Expr\\MethodCall || $receptor instanceof Expr\\NullsafeMethodCall) {
            $receptor = $receptor->var;
        }

        if ($receptor instanceof Expr\\StaticCall && $receptor->class instanceof Node\\Name) {
            $nombre = $receptor->class->getAttribute('resolvedName');
            $clase = $nombre instanceof Node\\Name ? $nombre->toString() : $receptor->class->toString();
            $clase = strtolower(ltrim($clase, '\\\\'));
            return $clase === 'http' || in_array($clase, self::CLIENTES_HTTP, true);
        }

        if ($receptor instanceof Expr\\New_ && $receptor->class instanceof Node\\Name) {
            $nombre = $receptor->class->getAttribute('resolvedName');
            $clase = $nombre instanceof Node\\Name ? $nombre->toString() : $receptor->class->toString();
            return in_array(strtolower(ltrim($clase, '\\\\')), self::CLIENTES_HTTP, true);
        }

        return false;
    }
}
