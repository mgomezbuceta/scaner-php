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
            && in_array($this->metodo($nodo), ['load', 'loadxml'], true)
            && $this->esDomDocument($nodo, $ctx)) {
            $entrada = $this->argPorNombre($nodo, $this->metodo($nodo) === 'load' ? 'filename' : 'source', 0);
            $flags = $this->argPorNombre($nodo, 'options', 1);
        } elseif ($nodo instanceof Expr\MethodCall && $this->metodo($nodo) === 'open'
            && $this->esXmlReader($nodo, $ctx)) {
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

    private function esXmlReader(Expr\MethodCall $llamada, Contexto $ctx): bool
    {
        $receptor = $llamada->var;
        if ($receptor instanceof Expr\New_ && $receptor->class instanceof Node\Name) {
            $nombre = $receptor->class->getAttribute('resolvedName');
            $clase = $nombre instanceof Node\Name ? $nombre->toString() : $receptor->class->toString();
            return strtolower(ltrim($clase, chr(92))) === 'xmlreader';
        }
        if ($receptor instanceof Expr\Variable && is_string($receptor->name)
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null && $ctx->metodoActual() !== null) {
            $clase = $ctx->indiceMetodos->tipoVariable($ctx->claseActual(), $ctx->metodoActual(), $receptor->name);
            return $clase !== null && strtolower(ltrim($clase, chr(92))) === 'xmlreader';
        }
        if ($receptor instanceof Expr\PropertyFetch
            && $receptor->var instanceof Expr\Variable && $receptor->var->name === 'this'
            && $receptor->name instanceof Node\Identifier
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null) {
            $clase = $ctx->indiceMetodos->tipoPropiedad($ctx->claseActual(), $receptor->name->toString());
            return $clase !== null && strtolower(ltrim($clase, chr(92))) === 'xmlreader';
        }
        return false;
    }

    private function esDomDocument(Expr\MethodCall $llamada, Contexto $ctx): bool
    {
        $receptor = $llamada->var;
        if ($receptor instanceof Expr\New_ && $receptor->class instanceof Node\Name) {
            $nombre = $receptor->class->getAttribute('resolvedName');
            $clase = $nombre instanceof Node\Name ? $nombre->toString() : $receptor->class->toString();
            return strtolower(ltrim($clase, chr(92))) === 'domdocument';
        }

        if ($receptor instanceof Expr\Variable && is_string($receptor->name)
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null && $ctx->metodoActual() !== null) {
            $clase = $ctx->indiceMetodos->tipoVariable($ctx->claseActual(), $ctx->metodoActual(), $receptor->name);
            return $clase !== null && strtolower(ltrim($clase, chr(92))) === 'domdocument';
        }

        if ($receptor instanceof Expr\PropertyFetch
            && $receptor->var instanceof Expr\Variable && $receptor->var->name === 'this'
            && $receptor->name instanceof Node\Identifier
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null) {
            $clase = $ctx->indiceMetodos->tipoPropiedad($ctx->claseActual(), $receptor->name->toString());
            return $clase !== null && strtolower(ltrim($clase, chr(92))) === 'domdocument';
        }

        return false;
    }
}
