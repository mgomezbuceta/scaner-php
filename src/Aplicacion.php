<?php
declare(strict_types=1);

namespace ScanerPhp;

use ScanerPhp\Analisis\AnalizadorCodigo;
use ScanerPhp\Analisis\IndiceMetodos;
use ScanerPhp\Informe\InformeConsola;
use ScanerPhp\Informe\InformeHtml;
use ScanerPhp\Informe\InformeJson;
use ScanerPhp\Informe\Resultado;
use ScanerPhp\Nucleo\Baseline;
use ScanerPhp\Nucleo\ExploradorArchivos;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Proyecto;
use ScanerPhp\Nucleo\Repositorio;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\Seguimiento;
use ScanerPhp\Nucleo\SanitizadorSalida;
use ScanerPhp\Informe\EscritorSeguro;
use ScanerPhp\Nucleo\TipoFramework;
use ScanerPhp\Reglas\Registro;

final class Aplicacion
{
    public const VERSION = '1.1.0';

    public const SALIDA_OK = 0;
    public const SALIDA_HALLAZGOS = 1;
    public const SALIDA_ERROR = 2;

    private const OPCIONES_VALOR = ['formato', 'salida', 'umbral', 'minima', 'baseline', 'excluir', 'reglas', 'omitir-reglas', 'id', 'estado', 'nota', 'responsable', 'rama'];
    private const OPCIONES_BANDERA = ['generar-baseline', 'sin-baseline', 'con-red', 'sin-red', 'leer-env', 'incluir-tests', 'incluir-reglas-especificas', 'sin-color', 'ayuda', 'version'];

    /** @param (\Closure(string,bool):?bool)|null $preguntar pregunta de sí o no con respuesta por defecto; null si nadie puede contestar */
    public function __construct(private readonly ?\Closure $preguntar = null)
    {
    }

    /** @param list<string> $argv */
    public function ejecutar(array $argv): int
    {
        try {
            [$comando, $posicionales, $opciones] = $this->parsear(array_slice($argv, 1));
            if (isset($opciones['version'])) {
                fwrite(STDOUT, 'scaner-php ' . self::VERSION . "\n");
                return self::SALIDA_OK;
            }
            return match ($comando) {
                'analizar' => $this->analizar($posicionales[0] ?? '.', $opciones),
                'reglas' => $this->listarReglas(),
                'seguimiento' => $this->gestionarSeguimiento($posicionales[0] ?? '.', $opciones),
                null, 'ayuda' => $this->ayuda(),
                default => throw new \InvalidArgumentException("Comando desconocido: {$comando}"),
            };
        } catch (\Throwable $e) {
            fwrite(STDERR, "Error: " . SanitizadorSalida::texto($e->getMessage()) . "\n");
            return self::SALIDA_ERROR;
        }
    }

    /** @param array<string,string|true> $opciones */
    private function analizar(string $origen, array $opciones): int
    {
        if (!Repositorio::esUrl($origen)) {
            if (isset($opciones['rama'])) {
                throw new \InvalidArgumentException('--rama solo se aplica al analizar la URL de un repositorio');
            }
            $proyecto = Proyecto::detectar($origen);
            $this->exigirEnv($proyecto, isset($opciones['leer-env']));
            return $this->analizarProyecto($proyecto, $opciones);
        }

        $this->atenderInterrupciones();
        fwrite(STDERR, "Descargando el repositorio en un directorio temporal...\n");
        $copia = Repositorio::clonar($origen, is_string($opciones['rama'] ?? null) ? $opciones['rama'] : null, $this->esInteractivo());
        try {
            $proyecto = Proyecto::detectar($copia);
            $proyecto->establecerIdentidad(Repositorio::identidad($origen));
            // Un .env de la copia ya está publicado en el repositorio: no es el del equipo del usuario.
            $this->exigirEnv($proyecto, true);
            return $this->analizarProyecto($proyecto, $opciones);
        } finally {
            Repositorio::eliminar($copia);
        }
    }

    /**
     * Si el proyecto tiene un .env (o config/app_local.php en CakePHP), hay que poder leerlo: sin permiso, o si no se puede abrir por
     * cualquier otra razón, no se analiza nada. Un informe sin esa configuración podría dar una
     * falsa sensación de seguridad.
     */
    private function exigirEnv(Proyecto $proyecto, bool $autorizado): void
    {
        $ficheros = $proyecto->ficherosEnv();
        if ($ficheros === []) {
            return;
        }
        foreach ($ficheros as $fichero) {
            if (($motivo = $proyecto->impedimentoEnv($fichero)) !== null) {
                $this->detenerPorEnv("no se puede leer {$fichero}: {$motivo}.");
            }
        }
        if (!$autorizado) {
            $lista = preg_replace('/, ([^,]+)$/', ' y $1', implode(', ', $ficheros)) ?? implode(', ', $ficheros);
            $respuesta = $this->preguntar(
                "Para analizar el proyecto hay que leer {$lista}. No se modifica y sus valores no aparecen en el informe. Sin permiso, el análisis se detiene. ¿Permites leerlo?",
                false
            );
            if ($respuesta !== true) {
                $this->detenerPorEnv(($respuesta === false
                    ? "no has dado permiso para leer {$lista}."
                    : "hace falta permiso para leer {$lista} y no hay una terminal donde pedirlo.")
                    . ' Para autorizarlo, responde «s» o usa --leer-env.');
            }
        }
        foreach ($ficheros as $fichero) {
            if (!$proyecto->cargarEnv($fichero)) {
                $this->detenerPorEnv("no se ha podido leer {$fichero}: se produjo un error al abrirlo o cambió durante la lectura. Vuelve a intentarlo.");
            }
        }
    }

    private function detenerPorEnv(string $motivo): never
    {
        throw new \RuntimeException("Análisis detenido: {$motivo}"
            . ' Esa configuración es la que activa la depuración y guarda las claves del proyecto; sin revisarla, el informe estaría incompleto y podría dar por seguro un proyecto que no lo es.'
            . ' No se ha analizado ni guardado nada.');
    }

    private function autorizarRed(Proyecto $proyecto, array $opciones): bool
    {
        if (isset($opciones['con-red']) || isset($opciones['sin-red'])) {
            return isset($opciones['con-red']);
        }
        return $proyecto->existe('composer.json') || $proyecto->existe('composer.lock')
            ? $this->preguntar('¿Consultar en Packagist si las librerías tienen vulnerabilidades conocidas? Solo se envían los nombres de los paquetes.', true) ?? false
            : false;
    }

    private function preguntar(string $pregunta, bool $porDefecto): ?bool
    {
        if ($this->preguntar !== null) {
            return ($this->preguntar)($pregunta, $porDefecto);
        }
        if (!$this->esInteractivo()) {
            return null;
        }
        fwrite(STDERR, $pregunta . ($porDefecto ? ' [S/n] ' : ' [s/N] '));
        $respuesta = strtolower(trim((string) fgets(STDIN)));
        return $respuesta === '' ? $porDefecto : in_array($respuesta, ['s', 'si', 'sí', 'y', 'yes'], true);
    }

    private function esInteractivo(): bool
    {
        return stream_isatty(STDIN) && stream_isatty(STDERR);
    }

    /** Ctrl+C debe borrar también la copia temporal. */
    private function atenderInterrupciones(): void
    {
        if (function_exists('pcntl_async_signals')) {
            pcntl_async_signals(true);
            foreach ([SIGINT, SIGTERM] as $senal) {
                pcntl_signal($senal, static fn () => throw new \RuntimeException('Análisis interrumpido.'));
            }
        }
    }

    /** Ningún fichero propio puede escribirse dentro del proyecto analizado. */
    private function exigirFueraDelProyecto(Proyecto $proyecto, string $ruta, string $que): void
    {
        if ($proyecto->contiene($ruta)) {
            throw new \InvalidArgumentException("{$que} no puede guardarse dentro del proyecto analizado: scaner-php no escribe en él. Elige otra ruta.");
        }
    }

    private function analizarProyecto(Proyecto $proyecto, array $opciones): int
    {
        $avisos = [];
        $inicio = microtime(true);
        $rutaSeguimiento = Seguimiento::rutaPorDefecto($proyecto->identidad());
        $rutaBaseline = is_string($opciones['baseline'] ?? null) ? $opciones['baseline'] : Baseline::rutaPorDefecto($proyecto->identidad());
        $destino = is_string($opciones['salida'] ?? null) ? $opciones['salida'] : null;
        $this->exigirFueraDelProyecto($proyecto, $rutaSeguimiento, 'El seguimiento');
        $this->exigirFueraDelProyecto($proyecto, $rutaBaseline, 'La baseline');
        if ($destino !== null) {
            $this->exigirFueraDelProyecto($proyecto, $destino, 'El informe');
        }
        $extension = strtolower(pathinfo($destino ?? '', PATHINFO_EXTENSION));
        $formato = (string) ($opciones['formato'] ?? (in_array($extension, ['html', 'json'], true) ? $extension : 'consola'));
        if (!in_array($formato, ['consola', 'json', 'html'], true)) {
            throw new \InvalidArgumentException("Formato desconocido: {$formato} (usa consola, json o html)");
        }
        if ($proyecto->framework !== TipoFramework::DESCONOCIDO && !$proyecto->versionSoportada()) {
            $avisos[] = "Versión {$proyecto->framework->value} {$proyecto->versionFramework} fuera del rango probado (Laravel 11-13, CakePHP 4-5).";
        }

        // Las preguntas van al principio: el análisis no se detiene después a esperar respuesta.
        $conRed = $this->autorizarRed($proyecto, $opciones);

        $filtroReglas = $this->lista($opciones['reglas'] ?? null);
        $omitidas = $this->lista($opciones['omitir-reglas'] ?? null);
        // Estas dos reglas conservan heurísticas específicas de una aplicación de referencia.
        // No deben ejecutarse en el análisis genérico salvo petición explícita.
        $reglasEspecificas = ['CONTROL_ACCESO_CAKE', 'CONTROL_ACCESO_LARAVEL'];
        $incluirEspecificas = isset($opciones['incluir-reglas-especificas'])
            || (bool) array_intersect($filtroReglas, $reglasEspecificas);
        $conocidas = array_map(fn ($r) => $r->id(), [...Registro::reglasCodigo(), ...Registro::reglasProyecto(false)]);
        $desconocidas = array_diff([...$filtroReglas, ...$omitidas], $conocidas);
        if ($desconocidas !== []) {
            // Con un ID mal escrito no se ejecutaría ninguna regla y el resultado parecería limpio.
            throw new \InvalidArgumentException('Reglas desconocidas: ' . implode(', ', $desconocidas) . '. Consulta la lista con: scaner reglas');
        }
        $minima = Severidad::desdeTexto((string) ($opciones['minima'] ?? 'baja'));
        $umbral = Severidad::desdeTexto((string) ($opciones['umbral'] ?? 'alta'));
        $activa = fn (string $id) => ($filtroReglas === [] || in_array($id, $filtroReglas, true))
            && !in_array($id, $omitidas, true)
            && ($incluirEspecificas || !in_array($id, $reglasEspecificas, true));

        // 1. Reglas de código
        $reglasCodigo = array_values(array_filter(Registro::reglasCodigo(), fn ($r) => $activa($r->id())));
        $explorador = new ExploradorArchivos($proyecto->ruta, isset($opciones['incluir-tests']), $this->lista($opciones['excluir'] ?? null));
        $ficheros = iterator_to_array($explorador->ficheros(), false);
        array_push($avisos, ...$explorador->avisos());
        $indiceMetodos = $reglasCodigo === [] ? null : new IndiceMetodos($proyecto, $ficheros);
        $analizador = new AnalizadorCodigo($proyecto, $reglasCodigo, $indiceMetodos);
        $hallazgos = [];
        if ($reglasCodigo !== []) {
            foreach ($ficheros as $fichero) {
                array_push($hallazgos, ...$analizador->analizarFichero($fichero));
            }
        }
        foreach ($analizador->errores as $error) {
            $avisos[] = "No se pudo analizar {$error}";
        }

        // 2. Reglas de proyecto
        $reglasProyecto = Registro::reglasProyecto($conRed, isset($opciones['incluir-tests']), $this->lista($opciones['excluir'] ?? null));
        foreach ($reglasProyecto as $regla) {
            if (!$activa($regla->id())) {
                continue;
            }
            array_push($hallazgos, ...$regla->analizar($proyecto));
            if ($regla instanceof Reglas\Proyecto\ReglaProyectoBase) {
                array_push($avisos, ...$regla->avisos);
            }
        }
        array_push($avisos, ...$proyecto->avisos());
        $hallazgos = $this->deduplicar($hallazgos);

        // 3. Seguimiento persistente: registra todos los hallazgos antes de filtros y baseline.
        $idsReglas = array_merge(
            array_map(fn ($r) => $r->id(), $reglasCodigo),
            array_map(fn ($r) => $r->id(), array_filter($reglasProyecto, fn ($r) => $activa($r->id())))
        );
        sort($idsReglas);
        $exclusiones = $this->lista($opciones['excluir'] ?? null);
        sort($exclusiones);
        $alcance = hash('sha256', json_encode([
            'reglas' => $idsReglas,
            'exclusiones' => $exclusiones,
            'tests' => isset($opciones['incluir-tests']),
            'con_red' => $conRed,
        ], JSON_THROW_ON_ERROR));
        $auditoriaCompleta = $filtroReglas === [] && $omitidas === [] && $exclusiones === [] && $conRed
            && $ficheros !== []
            && $analizador->analizados === count($ficheros)
            && $explorador->avisos() === []
            && $analizador->errores === []
            && $avisos === [];
        $seguimiento = new Seguimiento(
            $rutaSeguimiento,
            hash('sha256', $proyecto->identidad())
        );
        $registrosSeguimiento = $seguimiento->sincronizar($hallazgos, $alcance, $auditoriaCompleta, isset($opciones['incluir-tests']));

        if ($proyecto->esLaravel() && $proyecto->ficherosEnv() === []) {
            // Informativo: que no exista (lo normal en un repositorio) no hace parcial la auditoría.
            $avisos[] = 'El proyecto no contiene .env: no se ha revisado la configuración del entorno desplegado.';
        }

        // 4. Baseline
        $baseline = new Baseline($rutaBaseline);
        if (isset($opciones['generar-baseline'])) {
            $baseline->guardar($hallazgos, $proyecto->identidad());
            fwrite(STDERR, sprintf("Baseline guardada con %d hallazgos.\n", count($hallazgos)));
            return self::SALIDA_OK;
        }
        $ocultosBaseline = 0;
        if (!isset($opciones['sin-baseline']) && $baseline->existe()) {
            $antes = count($hallazgos);
            $hallazgos = array_values(array_filter($hallazgos, fn (Hallazgo $h) => !$baseline->contiene($h)));
            $ocultosBaseline = $antes - count($hallazgos);
        }

        // 5. Severidad mínima a mostrar
        $antes = count($hallazgos);
        $hallazgos = array_values(array_filter($hallazgos, fn (Hallazgo $h) => $h->severidad->value >= $minima->value));
        $ocultosSeveridad = $antes - count($hallazgos);

        $resultado = new Resultado($proyecto, $hallazgos, $analizador->analizados, $ocultosBaseline, $ocultosSeveridad, $avisos, microtime(true) - $inicio, $registrosSeguimiento, $auditoriaCompleta);

        // 6. Informe
        $informe = match ($formato) {
            'json' => (new InformeJson())->generar($resultado),
            'html' => (new InformeHtml())->generar($resultado),
            default => (new InformeConsola($destino === null && !isset($opciones['sin-color']) && $this->soportaColor()))->generar($resultado),
        };
        if ($destino !== null) {
            EscritorSeguro::escribir($destino, $informe);
            fwrite(STDERR, "Informe guardado correctamente (permisos 0600).\n");
        } else {
            fwrite(STDOUT, $informe);
        }

        foreach ($hallazgos as $h) {
            if ($h->severidad->value >= $umbral->value) {
                return self::SALIDA_HALLAZGOS;
            }
        }
        return self::SALIDA_OK;
    }

    /**
     * @param list<Hallazgo> $hallazgos
     * @return list<Hallazgo>
     */
    private function deduplicar(array $hallazgos): array
    {
        $unicos = [];
        foreach ($hallazgos as $h) {
            $clave = $h->regla . '|' . $h->fichero . '|' . $h->linea . '|' . $h->descripcion;
            if (!isset($unicos[$clave]) || $h->severidad->value > $unicos[$clave]->severidad->value) {
                $unicos[$clave] = $h;
            }
        }
        return array_values($unicos);
    }

    /** Lista o actualiza el seguimiento persistente de un proyecto. */
    private function gestionarSeguimiento(string $ruta, array $opciones): int
    {
        if (Repositorio::esUrl($ruta)) {
            Repositorio::validar($ruta);
            $identidad = Repositorio::identidad($ruta);
        } else {
            $identidad = Proyecto::detectar($ruta)->identidad();
        }
        $seguimiento = new Seguimiento(Seguimiento::rutaPorDefecto($identidad), hash('sha256', $identidad));
        $id = $opciones['id'] ?? null;
        $estado = $opciones['estado'] ?? null;
        if ($id !== null && (!is_string($id) || !preg_match('/^[a-f0-9]{24}$/D', $id))) {
            throw new \InvalidArgumentException('El identificador del hallazgo no tiene un formato válido.');
        }
        if ($id !== null && $estado === null) {
            $registro = $seguimiento->registros()[$id] ?? null;
            if (!is_array($registro)) throw new \InvalidArgumentException('No existe un hallazgo con ese identificador en el registro del proyecto.');
            fwrite(STDOUT, sprintf("%s  %s  %s\n", $id, $registro['estado'], $registro['hallazgo']['titulo'] ?? ''));
            foreach ($registro['historial'] as $evento) {
                fwrite(STDOUT, sprintf("  %s  %-10s  %s\n", $evento['fecha'] ?? '', $evento['estado'] ?? '', $evento['evento'] ?? ''));
                if (!empty($evento['nota'])) fwrite(STDOUT, "    Nota: " . SanitizadorSalida::texto((string) $evento['nota']) . "\n");
                if (!empty($evento['responsable'])) fwrite(STDOUT, "    Responsable: " . SanitizadorSalida::texto((string) $evento['responsable']) . "\n");
            }
            return self::SALIDA_OK;
        }
        if ($id !== null || $estado !== null) {
            if (!is_string($id) || !is_string($estado)) {
                throw new \InvalidArgumentException('Para cambiar un estado debes indicar --id=ID y --estado=ESTADO.');
            }
            $registro = $seguimiento->cambiarEstado(
                $id,
                $estado,
                is_string($opciones['nota'] ?? null) ? $opciones['nota'] : null,
                is_string($opciones['responsable'] ?? null) ? $opciones['responsable'] : null
            );
            fwrite(STDOUT, sprintf("Hallazgo %s: %s\n", $id, $registro['estado']));
            return self::SALIDA_OK;
        }
        $registros = $seguimiento->registros();
        if ($registros === []) {
            fwrite(STDOUT, "No hay hallazgos registrados. Ejecuta primero scaner analizar <ruta-proyecto>.\n");
            return self::SALIDA_OK;
        }
        foreach ($registros as $registro) {
            $hallazgo = $registro['hallazgo'] ?? [];
            fwrite(STDOUT, sprintf(
                "%s  %-10s  %s  %s\n",
                $registro['id'],
                $registro['estado'],
                SanitizadorSalida::texto((string) ($hallazgo['regla'] ?? '')),
                SanitizadorSalida::texto((string) ($hallazgo['titulo'] ?? ''))
            ));
        }
        return self::SALIDA_OK;
    }

    private function listarReglas(): int
    {
        fwrite(STDOUT, "Reglas de código:\n");
        foreach (Registro::reglasCodigo() as $regla) {
            fwrite(STDOUT, sprintf("  %-26s %s\n", $regla->id(), $regla->titulo()));
        }
        fwrite(STDOUT, "\nReglas de proyecto:\n");
        $reglasEspecificas = ['CONTROL_ACCESO_CAKE', 'CONTROL_ACCESO_LARAVEL'];
        foreach (Registro::reglasProyecto(false) as $regla) {
            $opcional = in_array($regla->id(), $reglasEspecificas, true) ? ' [específica: --incluir-reglas-especificas]' : '';
            fwrite(STDOUT, sprintf("  %-26s %s%s\n", $regla->id(), $regla->titulo(), $opcional));
        }
        return self::SALIDA_OK;
    }

    private function ayuda(): int
    {
        fwrite(STDOUT, <<<TXT
        scaner-php {$this->version()} — analizador estático de seguridad para proyectos PHP

        Uso:
          scaner analizar <url-repositorio> [--rama=RAMA] [opciones]
          scaner analizar <ruta-proyecto> [opciones]
          scaner reglas
          scaner seguimiento <ruta-proyecto> [--id=ID --estado=ESTADO] [--nota=TEXTO] [--responsable=PERSONA]

        Opciones:
          --salida=FICHERO           Guarda el informe fuera del proyecto; .html o .json fijan el formato
          --formato=consola|html|json  Formato del informe (por defecto: consola)
          --leer-env                 Autoriza a leer .env (Laravel) o config/.env y
                                     config/app_local.php (CakePHP) sin preguntar;
                                     si existe y no se puede leer, el análisis se detiene
          --minima=SEVERIDAD         Oculta hallazgos por debajo (baja|media|alta|critica; por defecto: baja)
          --umbral=SEVERIDAD         Devuelve código 1 si hay hallazgos de esta severidad o mayor (por defecto: alta)
          --generar-baseline         Silencia los hallazgos actuales en los informes
          --sin-baseline             Muestra también los hallazgos de la baseline
          --baseline=FICHERO         Ruta de la baseline (por defecto: ~/.config/scaner-php/baselines/)
          --reglas=ID,ID             Ejecuta solo estas reglas
          --omitir-reglas=ID,ID      No ejecuta estas reglas
          --excluir=dir,dir          Directorios adicionales a excluir (relativos al proyecto)
          --incluir-tests            Analiza también tests/
          --incluir-reglas-especificas Activa heurísticas específicas de CakePHP/Laravel
          --con-red                  Consulta en Packagist las dependencias sin preguntar (envía sus nombres)
          --sin-red                  No consulta la red y no pregunta
          --sin-color                Desactiva los colores

        Seguimiento persistente:
          Estados: abierto, en_curso, corregido, aceptado, reabierto
          Sin --id lista los hallazgos registrados; con --id y --estado cambia su estado.
          El historial se guarda fuera del proyecto en XDG_STATE_HOME (permisos 0700/0600).

        Códigos de salida: 0 sin hallazgos ≥ umbral · 1 hay hallazgos ≥ umbral · 2 error

        TXT);
        return self::SALIDA_OK;
    }

    private function version(): string
    {
        return self::VERSION;
    }

    /**
     * @param list<string> $argumentos
     * @return array{0:?string,1:list<string>,2:array<string,string|true>}
     */
    private function parsear(array $argumentos): array
    {
        $comando = null;
        $posicionales = [];
        $opciones = [];
        foreach ($argumentos as $argumento) {
            if (in_array($argumento, ['-h', '--help'], true)) {
                if (isset($opciones['ayuda'])) {
                    throw new \InvalidArgumentException('La opción --help no se puede repetir');
                }
                $opciones['ayuda'] = true;
                $comando = 'ayuda';
                continue;
            }
            if (in_array($argumento, ['-V', '--version'], true)) {
                if (isset($opciones['version'])) {
                    throw new \InvalidArgumentException('La opción --version no se puede repetir');
                }
                $opciones['version'] = true;
                continue;
            }
            if (str_starts_with($argumento, '--')) {
                [$nombre, $valor] = array_pad(explode('=', substr($argumento, 2), 2), 2, null);
                if (isset($opciones[$nombre])) {
                    throw new \InvalidArgumentException("La opción --{$nombre} no se puede repetir");
                }
                if (in_array($nombre, self::OPCIONES_BANDERA, true)) {
                    if ($valor !== null) {
                        throw new \InvalidArgumentException("La opción --{$nombre} no admite un valor");
                    }
                    $opciones[$nombre] = true;
                } elseif (in_array($nombre, self::OPCIONES_VALOR, true)) {
                    if ($valor === null || trim($valor) === '') {
                        throw new \InvalidArgumentException("La opción --{$nombre} necesita un valor (--{$nombre}=...)");
                    }
                    $opciones[$nombre] = $valor;
                } else {
                    throw new \InvalidArgumentException("Opción desconocida: --{$nombre}");
                }
                continue;
            }
            if ($comando === null) {
                $comando = $argumento;
            } else {
                $posicionales[] = $argumento;
            }
        }
        if (isset($opciones['ayuda'])) {
            $comando = 'ayuda';
        }
        if (count($posicionales) > 1) {
            throw new \InvalidArgumentException('El comando analizar solo admite una ruta de proyecto');
        }
        if (isset($opciones['con-red'], $opciones['sin-red'])) {
            throw new \InvalidArgumentException('--con-red y --sin-red son opciones incompatibles');
        }
        if (isset($opciones['generar-baseline'], $opciones['sin-baseline'])) {
            throw new \InvalidArgumentException('--generar-baseline y --sin-baseline son opciones incompatibles');
        }
        return [$comando, $posicionales, $opciones];
    }

    /** @return list<string> */
    private function lista(string|true|null $valor): array
    {
        return is_string($valor) ? array_values(array_filter(array_map('trim', explode(',', $valor)))) : [];
    }

    private function soportaColor(): bool
    {
        return getenv('NO_COLOR') === false && stream_isatty(STDOUT);
    }
}
