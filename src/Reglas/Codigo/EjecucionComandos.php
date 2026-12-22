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
    private const SANEADORES = ['escapeshellarg'];
    private const SHELLS = ['sh', 'bash', 'dash', 'ash', 'zsh', 'ksh', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh'];

    public function id(): string { return 'COMANDO_INYECCION'; }
    public function titulo(): string { return 'Posible inyección de comandos del sistema'; }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $comando = null;
        $donde = '';
        if (($funcion = $this->funcion($nodo)) !== null && in_array($funcion, self::FUNCIONES, true)) {
            $comando = $funcion === 'pcntl_exec'
                ? $this->argPorNombre($nodo, 'path', 0)
                : $this->argPorNombre($nodo, 'command', 0);
            $donde = "{$funcion}()";
        } elseif ($nodo instanceof Expr\ShellExec) {
            $comando = new Node\Scalar\InterpolatedString($nodo->parts);
            $donde = 'operador de comillas invertidas (``)';
        } elseif ($this->claseEstatica($nodo) === 'process' && in_array($this->metodo($nodo), ['run', 'start', 'command', 'fromshellcommandline'], true)) {
            $comando = $this->argPorNombre($nodo, 'command', 0);
            $donde = 'Process::' . $this->metodo($nodo) . '()';
        }
        if ($comando === null) { return; }

        // proc_open([...]) y Process::run([...]) usan argv sin shell. No hay
        // inyección de metacaracteres, pero el ejecutable nunca debe ser tainted.
        if ($comando instanceof Expr\Array_) {
            $ejecutable = $comando->items[0]->value ?? null;
            if ($ejecutable !== null && $ctx->nivel($ejecutable) === Nivel::CONTAMINADO) {
                $ctx->reportar($this, Severidad::CRITICA, $nodo,
                    "Se ejecuta un binario cuyo nombre procede de la petición del usuario mediante {$donde}.",
                    'Fija el ejecutable en código y valida por separado cada argumento; usar argv evita la shell, pero no impide elegir un binario arbitrario.');
            } elseif ($this->shellConOrdenContaminada($comando, $ctx)) {
                $ctx->reportar($this, Severidad::CRITICA, $nodo,
                    "{$donde} invoca un intérprete de comandos (sh -c o equivalente) cuya orden contiene datos de la petición del usuario.",
                    'Ejecuta directamente el programa con sus argumentos en el array. Pasar la orden a sh -c vuelve a introducir la shell que argv evita.');
            }
            return;
        }

        // escapeshellcmd() neutraliza metacaracteres de shell, pero no convierte
        // el valor en un argumento único: espacios y opciones siguen permitiendo
        // inyección de argumentos. No equivale a escapeshellarg().
        if ($comando instanceof Expr\FuncCall && $this->funcion($comando) === 'escapeshellcmd'
            && $ctx->nivel($comando) !== Nivel::SEGURO) {
            $ctx->reportar($this, Severidad::MEDIA, $nodo,
                "Se construye {$donde} con escapeshellcmd() aplicado a datos externos; puede persistir una inyección de argumentos.",
                'No interpolar datos del usuario en una cadena de shell. Usa argv (proc_open/Process con array) y valida cada argumento; si necesitas una cadena, escapa cada argumento individualmente con escapeshellarg().');
            return;
        }

        if ($this->ejecutableControladoPorDatoEscapado($comando, $ctx)) {
            $ctx->reportar($this, Severidad::CRITICA, $nodo,
                "El nombre del ejecutable de {$donde} procede de la petición del usuario; escapeshellarg() solo lo convierte en un token, no fija qué programa se ejecuta.",
                'Fija el ejecutable en código y utiliza escapeshellarg() únicamente para argumentos separados. Preferiblemente usa argv con un ejecutable constante.');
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

    /**
     * escapeshellarg() protege un argumento, pero no hace seguro el comando
     * cuando el valor escapado constituye (total o parcialmente) el ejecutable.
     */
    private function ejecutableControladoPorDatoEscapado(Expr $comando, Contexto $ctx): bool
    {
        $tokenLiteral = '';
        foreach ($this->partesCadena($comando) as $parte) {
            if ($parte instanceof Node\Scalar\String_ || $parte instanceof Node\InterpolatedStringPart) {
                $texto = $tokenLiteral === '' ? ltrim($parte->value) : $parte->value;
                if (preg_match('/[\s]/', $texto, $coincidencia, PREG_OFFSET_CAPTURE)) {
                    $prefijo = $tokenLiteral . substr($texto, 0, $coincidencia[0][1]);
                    if ($prefijo !== '') {
                        return false; // El primer token (ejecutable) ya es literal.
                    }
                    continue; // Solo había espacios iniciales.
                }
                $tokenLiteral .= $texto;
                continue;
            }

            if ($parte instanceof Expr\FuncCall && $this->funcion($parte) === 'escapeshellarg') {
                $argumento = $this->arg($parte, 0);
                if ($argumento !== null && $ctx->nivel($argumento) === Nivel::CONTAMINADO) {
                    return true;
                }
            }
            // Cualquier otra expresión ($binario, PHP_BINARY...) ya forma parte del ejecutable;
            // si está contaminada, la detecta la evaluación general del comando.
            return false;
        }

        return false;
    }

    /** ['sh', '-c', $orden]: el array no protege si el programa es una shell. */
    private function shellConOrdenContaminada(Expr\Array_ $comando, Contexto $ctx): bool
    {
        $ejecutable = $comando->items[0]->value ?? null;
        if (!$ejecutable instanceof Node\Scalar\String_
            || !in_array(strtolower(basename(str_replace('\\', '/', $ejecutable->value))), self::SHELLS, true)) {
            return false;
        }
        $orden = false;
        foreach (array_slice($comando->items, 1) as $item) {
            if ($item === null) {
                continue;
            }
            if ($orden) {
                // Tras la orden, los elementos son $0, $1...: datos, no código.
                return $ctx->nivel($item->value, self::SANEADORES) === Nivel::CONTAMINADO;
            }
            $orden = $item->value instanceof Node\Scalar\String_
                && preg_match('/^(?:-[a-z]*c|-command|\/[ck])$/i', $item->value->value) === 1;
        }
        return false;
    }
}
