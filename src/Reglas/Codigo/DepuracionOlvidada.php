<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class DepuracionOlvidada extends ReglaBase
{
    private const FUNCIONES = ['dd', 'dump', 'ddd', 'var_dump', 'var_export', 'print_r', 'debug', 'pr', 'ray', 'debug_zval_dump', 'debug_print_backtrace', 'stacktrace'];

    public function id(): string
    {
        return 'DEPURACION_OLVIDADA';
    }

    public function titulo(): string
    {
        return 'Código de depuración olvidado';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $funcion = $this->funcion($nodo);
        if ($funcion === 'phpinfo') {
            $ctx->reportar($this, Severidad::ALTA, $nodo, 'phpinfo() expone la configuración completa del servidor.', 'Elimínalo.');
            return;
        }
        if ($funcion === null || !in_array($funcion, self::FUNCIONES, true)) {
            return;
        }
        // Solo se considera seguro el modo de retorno cuando es inequívocamente verdadero.
        if (in_array($funcion, ['print_r', 'var_export'], true) && $this->devuelveCadena($this->argPorNombre($nodo, 'return', 1))) {
            return;
        }
        $ctx->reportar($this, Severidad::BAJA, $nodo,
            "{$funcion}() puede exponer datos internos si llega a producción.",
            'Elimínalo o sustitúyelo por el logger (Log::debug / $this->log).');
    }


    private function devuelveCadena(?Node $opcion): bool
    {
        if ($opcion instanceof Node\Expr\ConstFetch) {
            return strtolower($opcion->name->toString()) === 'true';
        }
        return $opcion instanceof Node\Scalar\LNumber && $opcion->value === 1;
    }
}
