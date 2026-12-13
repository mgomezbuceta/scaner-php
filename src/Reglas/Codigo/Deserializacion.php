<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class Deserializacion extends ReglaBase
{
    public function id(): string
    {
        return 'DESERIALIZACION_INSEGURA';
    }

    public function titulo(): string
    {
        return 'Deserialización insegura';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        if ($this->funcion($nodo) !== 'unserialize') {
            return;
        }
        // Solo allowed_classes=false bloquea de forma verificable la creación de objetos.
        // true, una lista de clases o unas opciones dinámicas no garantizan evitar POP chains.
        $opciones = $this->argPorNombre($nodo, 'options', 1);
        if ($this->desactivaClasesPermitidas($opciones)) {
            return;
        }
        $nivel = $ctx->nivel($this->argPorNombre($nodo, 'data', 0));
        if ($nivel === Nivel::SEGURO) {
            return;
        }
        $contaminado = $nivel === Nivel::CONTAMINADO;
        $ctx->reportar($this, $contaminado ? Severidad::CRITICA : Severidad::MEDIA, $nodo,
            $contaminado
                ? 'unserialize() recibe datos de la petición del usuario: permite inyección de objetos PHP (POP chains → RCE).'
                : 'unserialize() sin la opción allowed_classes.',
            "Usa json_decode() o, si necesitas unserialize(), pasa ['allowed_classes' => false] y valida el formato de los datos.");
    }
    private function desactivaClasesPermitidas(?Node\Expr $opciones): bool
    {
        if (!$opciones instanceof Node\Expr\Array_) {
            return false;
        }
        foreach ($opciones->items as $item) {
            if ($item === null || !$item->key instanceof Node\Scalar\String_
                || $item->key->value !== 'allowed_classes') {
                continue;
            }
            return $item->value instanceof Node\Expr\ConstFetch
                && strtolower($item->value->name->toString()) === 'false';
        }
        // Sin la clave, PHP mantiene allowed_classes=true por defecto.
        return false;
    }

}
