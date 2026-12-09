<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class EjecucionComandos extends ReglaBase
{
    private const FUNCIONES = ['exec', 'shell_exec', 'system', 'passthru', 'popen', 'proc_open', 'pcntl_exec', 'expect_popen'];
    private const SANEADORES = ['escapeshellarg', 'escapeshellcmd'];

    public function id(): string
    {
        return 'COMANDO_INYECCION';
    }

    public function titulo(): string
    {
        return 'Posible inyección de comandos del sistema';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $comando = null;
        $donde = '';
        if (($funcion = $this->funcion($nodo)) !== null && in_array($funcion, self::FUNCIONES, true)) {
            $comando = $this->arg($nodo, 0);
            $donde = "{$funcion}()";
        } elseif ($nodo instanceof Expr\ShellExec) {
            $comando = new Node\Scalar\InterpolatedString($nodo->parts);
            $donde = 'operador de comillas invertidas (``)';
        } elseif ($this->claseEstatica($nodo) === 'process' && in_array($this->metodo($nodo), ['run', 'start', 'command', 'fromshellcommandline'], true)) {
            $comando = $this->arg($nodo, 0);
            $donde = 'Process::' . $this->metodo($nodo) . '()';
            // Process::run([...]) con array no pasa por la shell.
            if ($comando instanceof Expr\Array_) {
                return;
            }
        }
        if ($comando === null) {
            return;
        }

        if ($comando instanceof Expr\\Array_) {
            $ejecutable = $comando->items[0]->value ?? null;
            if ($ejecutable !== null && $ctx->nivel($ejecutable) === Nivel::CONTAMINADO) {
                $ctx->reportar($this, Severidad::CRITICA, $nodo,
                    "Se ejecuta un binario cuyo nombre procede de la petición del usuario mediante {$donde}.",
                    'Fija el ejecutable en código y valida por separado cada argumento; usar argv evita la shell, pero no impide elegir un binario arbitrario.');
            }
            return;
        }

        $nivel = $ctx->nivel($comando, self::SANEADORES);
        if ($nivel === Nivel::CONTAMINADO) {
            $ctx->reportar($this, Severidad::CRITICA, $nodo,
                "Se ejecuta un comando del sistema con {$donde} usando datos de la petición del usuario.",
                'Evita la shell: pasa el comando como array (Process / proc_open con array) o escapa cada argumento con escapeshellarg().');
        } elseif ($nivel === Nivel::DINAMICO) {
            $ctx->reportar($this, Severidad::MEDIA, $nodo,
                "Se ejecuta un comando del sistema construido dinámicamente con {$donde}.",
                'Comprueba el origen de cada variable y escápala con escapeshellarg(), o usa la forma con array.');
        } elseif ($nivel === Nivel::DESCONOCIDO) {
            $ctx->reportar($this, Severidad::BAJA, $nodo,
                "Se ejecuta un comando del sistema con {$donde} a partir de un valor de origen desconocido.",
                'Verifica que el valor no puede venir del usuario.');
        }
    }
}
