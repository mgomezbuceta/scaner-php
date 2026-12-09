<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class Ssrf extends ReglaBase
{
    private const VERBOS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'send', 'request'];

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
            if ($opcion instanceof Expr\ConstFetch && $opcion->name->toString() === 'CURLOPT_URL') {
                $url = $this->arg($nodo, 2);
            }
        } elseif ($funcion === 'curl_setopt_array') {
            $opciones = $this->arg($nodo, 1);
            if ($opciones instanceof Expr\Array_) {
                foreach ($opciones->items as $item) {
                    if ($item instanceof Node\ArrayItem
                        && $item->key instanceof Expr\ConstFetch
                        && strcasecmp($item->key->name->toString(), 'CURLOPT_URL') === 0) {
                        // En arrays PHP prevalece la última aparición de una clave repetida.
                        $url = $item->value;
                    }
                }
            }
        } elseif (in_array($this->metodo($nodo), self::VERBOS, true)) {
            // Http::get($url) o Http::withHeaders(...)->get($url)
            $esHttp = $this->claseEstatica($nodo) === 'http'
                || ($nodo instanceof Expr\MethodCall && $this->cadenaContieneEstatica($nodo->var, 'http'))
                || ($nodo instanceof Expr\MethodCall && $nodo->var instanceof Expr\Variable && is_string($nodo->var->name)
                    && in_array(strtolower($nodo->var->name), ['http', 'client', 'httpclient', 'guzzle'], true));
            if ($esHttp) {
                $indice = $this->metodo($nodo) === 'request' || $this->metodo($nodo) === 'send' ? 1 : 0;
                $url = $this->arg($nodo, $indice);
            }
        }
        if ($url !== null && $ctx->nivel($url) === Nivel::CONTAMINADO) {
            $ctx->reportar($this, Severidad::ALTA, $nodo,
                'Se hace una petición HTTP a una URL que procede de la petición del usuario.',
                'Valida el host contra una lista blanca y bloquea IPs internas (127.0.0.0/8, 10/8, 169.254.169.254...).');
        }
    }
}
