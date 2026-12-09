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
        // Con 'allowed_classes' se impide la inyección de objetos.
        if ($this->arg($nodo, 1) !== null) {
            return;
        }
        $nivel = $ctx->nivel($this->arg($nodo, 0));
        if ($nivel === Nivel::SEGURO) {
            return;
        }
        $contaminado = $nivel === Nivel::CONTAMINADO;
        $ctx->reportar($this, $contaminado ? Severidad::CRITICA : Severidad::MEDIA, $nodo,
            $contaminado
                ? 'unserialize() recibe datos de la petición del usuario: permite inyección de objetos PHP (POP chains → RCE).'
                : 'unserialize() sin la opción allowed_classes.',
            "Usa json_decode() o, si necesitas unserialize(), pasa ['allowed_classes' => false] (o una lista explícita).");
    }
}
