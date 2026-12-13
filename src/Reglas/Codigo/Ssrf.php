<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class Ssrf extends ReglaBase
{
    private const VERBOS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'send', 'request'];
    private const CLIENTES_HTTP = [
        'guzzlehttp\client',
        'guzzlehttp\clientinterface',
        'cake\http\client',
        'symfony\component\httpclient\httpclient',
        'symfony\contracts\httpclient\httpclientinterface',
        'symfony\component\httpclient\curlhttpclient',
        'symfony\component\httpclient\nativehttpclient',
        'illuminate\http\client\factory',
        'illuminate\support\facades\http',
        'illuminate\http\client\pendingrequest',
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
        $wrapperHttp = false;
        $urlSinEsquemaConfirmado = false;
        if ($funcion === 'get_headers') {
            // get_headers() siempre opera sobre una URL remota.
            $url = $this->argPorNombre($nodo, 'url', 0);
            $wrapperHttp = true;
        } elseif (in_array($funcion, ['file_get_contents', 'fopen', 'readfile', 'getimagesize', 'simplexml_load_file', 'file', 'copy'], true)) {
            $candidato = $funcion === 'copy'
                ? $this->argPorNombre($nodo, 'from', 0)
                : $this->argPorNombre($nodo, 'filename', 0);
            if ($candidato !== null && $this->prefijoUrlRemota($candidato)) {
                $url = $candidato;
                $wrapperHttp = true;
            } elseif ($candidato !== null
                && $ctx->nivel($candidato) === Nivel::CONTAMINADO
                && $this->prefijoFijo($candidato) === null) {
                // Sin prefijo local conocido, el dato podría ser una URL HTTP(S) completa.
                $url = $candidato;
                $wrapperHttp = true;
                $urlSinEsquemaConfirmado = true;
            }
        } elseif ($funcion === 'curl_init') {
            $url = $this->argPorNombre($nodo, 'url', 0);
        } elseif ($funcion === 'curl_setopt') {
            $opcion = $this->argPorNombre($nodo, 'option', 1);
            if ($opcion instanceof Expr\ConstFetch && strcasecmp($opcion->name->toString(), 'CURLOPT_URL') === 0) {
                $url = $this->argPorNombre($nodo, 'value', 2);
            }
        } elseif ($funcion === 'curl_setopt_array') {
            $opciones = $this->argPorNombre($nodo, 'options', 1);
            if ($opciones instanceof Expr\Array_) {
                foreach ($opciones->items as $item) {
                    if (!$item instanceof Node\ArrayItem) {
                        continue;
                    }
                    if ($item->key instanceof Expr\ConstFetch
                        && strcasecmp($item->key->name->toString(), 'CURLOPT_URL') === 0) {
                        // En arrays PHP prevalece la última aparición de una clave repetida.
                        $url = $item->value;
                    } elseif (($item->unpack || ($item->key !== null && $ctx->nivel($item->key) === Nivel::CONTAMINADO))
                        && $ctx->nivel($item->value) === Nivel::CONTAMINADO) {
                        // Una clave dinámica o un unpack contaminado puede introducir CURLOPT_URL.
                        $url = $item->value;
                    }
                }
            }
        } elseif ($this->metodo($nodo) === 'withoptions'
            && ($claseCliente = $this->claseClienteHttp($nodo, $ctx)) !== null
            && in_array(strtolower(ltrim($claseCliente, chr(92))), ['illuminate\support\facades\http', 'illuminate\http\client\pendingrequest'], true)) {
            $opciones = $this->argPorNombre($nodo, 'options', 0);
            if ($opciones instanceof Expr\Array_) {
                foreach ($opciones->items as $item) {
                    if ($item instanceof Node\ArrayItem && $item->key instanceof Node\Scalar\String_
                        && in_array(strtolower($item->key->value), ['base_uri', 'url'], true)
                        && $ctx->nivel($item->value) === Nivel::CONTAMINADO) {
                        $url = $item->value;
                    }
                }
            }
        } elseif (in_array($this->metodo($nodo), self::VERBOS, true) && ($claseCliente = $this->claseClienteHttp($nodo, $ctx)) !== null) {
            $metodo = $this->metodo($nodo);
            // CakePHP request($url, ...); Guzzle/Symfony/Laravel request($method, $url).
            $claseNormalizada = strtolower(ltrim($claseCliente, chr(92)));
            $esLaravelHttp = in_array($claseNormalizada, ['illuminate\support\facades\http', 'illuminate\http\client\pendingrequest'], true);
            if ($metodo === 'send' && !$esLaravelHttp) {
                $url = null; // Guzzle send() recibe un RequestInterface, no una URL.
            } else {
                $indice = in_array($metodo, ['request', 'send'], true) && $claseNormalizada !== 'cake\http\client' ? 1 : 0;
                $nombreUrl = str_starts_with($claseNormalizada, 'guzzlehttp\\') ? 'uri' : 'url';
                $url = $this->argPorNombre($nodo, $nombreUrl, $indice);
            }
        }

        if ($url !== null && $ctx->nivel($url) === Nivel::CONTAMINADO) {
            $ctx->reportar($this, $urlSinEsquemaConfirmado ? Severidad::MEDIA : Severidad::ALTA, $nodo,
                $urlSinEsquemaConfirmado
                    ? 'Un wrapper de streams de PHP recibe un destino controlado por el usuario. Si el valor contiene una URL HTTP(S) y allow_url_fopen está habilitado, puede producir SSRF.'
                    : ($wrapperHttp
                        ? 'Un wrapper HTTP de PHP realiza una petición remota con una URL controlada por el usuario (posible SSRF).'
                        : 'Se hace una petición HTTP a una URL que procede de la petición del usuario.'),
                'Aplica una lista blanca estricta de destinos; valida IPv4 e IPv6 públicas después de resolver DNS, fija la IP validada al conectar, desactiva o revalida cada redirección y bloquea destinos locales, privados y de metadatos.',
                $urlSinEsquemaConfirmado ? Certeza::POTENCIAL : Certeza::PROBABLE);
        }
    }

    /** Reconoce únicamente esquemas HTTP(S) explícitos en el prefijo estático de una URL. */
    private function prefijoUrlRemota(Expr $expresion): bool
    {
        if ($expresion instanceof Node\Scalar\String_) {
            return preg_match('#^\s*https?://#i', $expresion->value) === 1;
        }
        if ($expresion instanceof Expr\BinaryOp\Concat) {
            if ($this->prefijoUrlRemota($expresion->left)) {
                return true;
            }
            return $expresion->left instanceof Node\Scalar\String_
                && trim($expresion->left->value) === ''
                && $this->prefijoUrlRemota($expresion->right);
        }
        return false;
    }

    /**
     * Devuelve el prefijo literal inicial de una expresión concatenada.
     * null significa que la entrada puede controlar desde el primer carácter.
     */
    private function prefijoFijo(Expr $expresion): ?string
    {
        if ($expresion instanceof Node\Scalar\String_) {
            return $expresion->value;
        }
        if ($expresion instanceof Expr\BinaryOp\Concat) {
            $izquierda = $this->prefijoFijo($expresion->left);
            if ($izquierda !== null && trim($izquierda) !== '') {
                return $izquierda;
            }
            if ($izquierda !== null) {
                return $this->prefijoFijo($expresion->right);
            }
        }
        return null;
    }

    /** Devuelve la clase real del cliente HTTP, resolviendo cadenas, tipos locales y propiedades tipadas. */
    private function claseClienteHttp(Node $nodo, Contexto $ctx): ?string
    {
        if ($nodo instanceof Expr\StaticCall && $nodo->class instanceof Node\Name) {
            $resuelto = $nodo->class->getAttribute('resolvedName');
            $clase = $resuelto instanceof Node\Name ? $resuelto->toString() : $nodo->class->toString();
            return $this->esClaseHttp($clase) ? $clase : null;
        }

        if (!$nodo instanceof Expr\MethodCall && !$nodo instanceof Expr\NullsafeMethodCall) {
            return null;
        }

        $receptor = $nodo->var;
        while ($receptor instanceof Expr\MethodCall || $receptor instanceof Expr\NullsafeMethodCall) {
            $receptor = $receptor->var;
        }

        if ($receptor instanceof Expr\StaticCall && $receptor->class instanceof Node\Name) {
            $resuelto = $receptor->class->getAttribute('resolvedName');
            $clase = $resuelto instanceof Node\Name ? $resuelto->toString() : $receptor->class->toString();
            return $this->esClaseHttp($clase) ? $clase : null;
        }

        if ($receptor instanceof Expr\New_ && $receptor->class instanceof Node\Name) {
            $resuelto = $receptor->class->getAttribute('resolvedName');
            $clase = $resuelto instanceof Node\Name ? $resuelto->toString() : $receptor->class->toString();
            return $this->esClaseHttp($clase) ? $clase : null;
        }

        if ($receptor instanceof Expr\Variable && is_string($receptor->name)
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null && $ctx->metodoActual() !== null) {
            $clase = $ctx->indiceMetodos->tipoVariable($ctx->claseActual(), $ctx->metodoActual(), $receptor->name);
            return $clase !== null && $this->esClaseHttp($clase) ? $clase : null;
        }

        if ($receptor instanceof Expr\PropertyFetch
            && $receptor->var instanceof Expr\Variable && $receptor->var->name === 'this'
            && $receptor->name instanceof Node\Identifier
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null) {
            $clase = $ctx->indiceMetodos->tipoPropiedad($ctx->claseActual(), $receptor->name->toString());
            return $clase !== null && $this->esClaseHttp($clase) ? $clase : null;
        }

        return null;
    }

    private function esClaseHttp(string $clase): bool
    {
        return in_array(strtolower(ltrim($clase, chr(92))), self::CLIENTES_HTTP, true);
    }

}
