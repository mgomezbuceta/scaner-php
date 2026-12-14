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

/**
 * Detecta el uso de entidades externas en parsers XML cuando el documento
 * procede de una fuente no confiable y se habilitan opciones peligrosas.
 */
final class Xxe extends ReglaBase
{
    private const FLAGS_ENTIDADES_EXTERNAS = [
        'libxml_noent',
        'libxml_dtdload',
        'libxml_dtdattr',
        'libxml_dtdvalid',
    ];

    public function id(): string
    {
        return 'XXE';
    }

    public function titulo(): string
    {
        return 'Entidades externas XML habilitadas (XXE)';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $entrada = null;
        $flags = null;

        $funcion = $this->funcion($nodo);
        if (in_array($funcion, ['simplexml_load_string', 'simplexml_load_file'], true)) {
            $entrada = $this->argPorNombre($nodo, $funcion === 'simplexml_load_file' ? 'filename' : 'data', 0);
            $flags = $this->argPorNombre($nodo, 'options', 2);
        } elseif ($nodo instanceof Expr\StaticCall
            && $nodo->class instanceof Node\Name
            && strtolower($nodo->class->getLast()) === 'xmlreader'
            && $this->metodo($nodo) === 'xml') {
            $entrada = $this->argPorNombre($nodo, 'source', 0);
            $flags = $this->argPorNombre($nodo, 'flags', 2);
        } elseif ($nodo instanceof Expr\MethodCall
            && in_array($this->metodo($nodo), ['load', 'loadxml'], true)) {
            $entrada = $this->argPorNombre($nodo, $this->metodo($nodo) === 'load' ? 'filename' : 'source', 0);
            $flags = $this->argPorNombre($nodo, 'options', 1);
        } elseif ($nodo instanceof Expr\MethodCall && $this->metodo($nodo) === 'open') {
            $entrada = $this->argPorNombre($nodo, 'uri', 0);
            $flags = $this->argPorNombre($nodo, 'flags', 2);
        }

        if ($entrada === null || $flags === null
            || $ctx->nivel($entrada) !== Nivel::CONTAMINADO
            || !$this->habilitaEntidadesExternas($flags)) {
            return;
        }

        $ctx->reportar(
            $this,
            Severidad::ALTA,
            $nodo,
            'Un parser XML procesa datos no confiables con opciones que habilitan la carga o sustitución de entidades externas (posible XXE y lectura de ficheros locales).',
            'No habilites LIBXML_NOENT, LIBXML_DTDLOAD, LIBXML_DTDATTR ni LIBXML_DTDVALID para XML no confiable. LIBXML_NONET solo bloquea accesos de red; no evita por sí mismo la lectura de ficheros locales.',
            Certeza::PROBABLE,
        );
    }

    private function habilitaEntidadesExternas(Expr $flags): bool
    {
        $nodos = (new \PhpParser\NodeFinder())->findInstanceOf($flags, Expr\ConstFetch::class);
        foreach ($nodos as $constante) {
            if (in_array(strtolower($constante->name->getLast()), self::FLAGS_ENTIDADES_EXTERNAS, true)) {
                return true;
            }
        }
        return false;
    }

}
