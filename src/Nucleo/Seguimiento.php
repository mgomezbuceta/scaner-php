<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/**
 * Registro persistente de hallazgos. Se almacena fuera del proyecto y conserva
 * estados e historial; una auditoría parcial nunca cierra hallazgos ausentes.
 */
final class Seguimiento
{
    public const ESTADOS = ['abierto', 'en_curso', 'corregido', 'aceptado', 'reabierto'];
    private const MAX_BYTES = 67108864;
    private array $datos;

    public function __construct(public readonly string $fichero, private readonly string $proyectoId)
    {
        $this->datos = $this->leer();
    }

    public static function rutaPorDefecto(string $rutaProyecto): string
    {
        $base = getenv('XDG_STATE_HOME') ?: ((getenv('HOME') ?: sys_get_temp_dir()) . '/.local/state');
        $id = hash('sha256', $rutaProyecto);
        return rtrim($base, '/') . '/scaner-php/seguimiento/' . $id . '.json';
    }

    public static function idHallazgo(Hallazgo $h): string
    {
        $base = [
            SanitizadorSalida::texto($h->regla),
            SanitizadorSalida::texto($h->fichero),
            $h->tipo->value,
        ];
        if ($h->identidad !== '') {
            // Identidad derivada del nodo AST: no depende de la línea ni de la redacción del aviso.
            $base[] = preg_replace('/\s+/', ' ', trim($h->identidad)) ?? trim($h->identidad);
        } else {
            // Compatibilidad para hallazgos construidos fuera del análisis AST y registros antiguos.
            $base[] = SanitizadorSalida::texto($h->titulo);
            $base[] = preg_replace('/\s+/', ' ', trim(SanitizadorSalida::texto($h->descripcion))) ?? trim(SanitizadorSalida::texto($h->descripcion));
        }
        return substr(hash('sha256', implode('|', $base)), 0, 24);
    }

    /** Calcula el identificador del esquema anterior para migrar registros sin perder su historial. */
    private static function idHallazgoAnterior(Hallazgo $h): string
    {
        $descripcion = preg_replace('/\s+/', ' ', trim(SanitizadorSalida::texto($h->descripcion))) ?? trim(SanitizadorSalida::texto($h->descripcion));
        return substr(hash('sha256', implode('|', [
            SanitizadorSalida::texto($h->regla),
            SanitizadorSalida::texto($h->fichero),
            SanitizadorSalida::texto($h->titulo),
            $descripcion,
            $h->tipo->value,
        ])), 0, 24);
    }

    /** @param list<Hallazgo> $hallazgos @return array<string,array<string,mixed>> */
    public function sincronizar(array $hallazgos, string $alcance, bool $auditoriaCompleta, bool $incluirTests = false): array
    {
        return $this->bloqueado(function () use ($hallazgos, $alcance, $auditoriaCompleta, $incluirTests): array {
            $this->datos = $this->leer();
            $ahora = date(DATE_ATOM);
            $mismoAlcanceCompleto = ($this->datos['alcance_completo'] ?? null) === $alcance;
            $vistos = [];

            foreach ($hallazgos as $h) {
                $id = self::idHallazgo($h);
                $vistos[$id] = true;
                if (!isset($this->datos['hallazgos'][$id])) {
                    // Migra el identificador anterior cuando su huella histórica coincide exactamente.
                    $idAnterior = self::idHallazgoAnterior($h);
                    if (isset($this->datos['hallazgos'][$idAnterior])) {
                        $registroAnterior = $this->datos['hallazgos'][$idAnterior];
                        unset($this->datos['hallazgos'][$idAnterior]);
                        $registroAnterior['id'] = $id;
                        $registroAnterior['hallazgo'] = $h->aArray();
                        $registroAnterior['actualizado'] = $ahora;
                        if ($registroAnterior['estado'] === 'corregido') {
                            $registroAnterior['estado'] = 'reabierto';
                            $registroAnterior['historial'][] = [
                                'fecha' => $ahora,
                                'estado' => 'reabierto',
                                'evento' => 'detectado de nuevo durante la migración del identificador',
                            ];
                        } elseif ($registroAnterior['estado'] === 'aceptado') {
                            $registroAnterior['historial'][] = [
                                'fecha' => $ahora,
                                'estado' => 'aceptado',
                                'evento' => 'riesgo aceptado detectado de nuevo durante la migración del identificador',
                            ];
                        }
                        if (count($registroAnterior['historial']) > 1000) {
                            $registroAnterior['historial'] = array_slice($registroAnterior['historial'], -1000);
                        }
                        $this->datos['hallazgos'][$id] = $registroAnterior;
                        continue;
                    }
                    $this->datos['hallazgos'][$id] = [
                        'id' => $id,
                        'estado' => 'abierto',
                        'creado' => $ahora,
                        'actualizado' => $ahora,
                        'responsable' => null,
                        'hallazgo' => $h->aArray(),
                        'historial' => [['fecha' => $ahora, 'estado' => 'abierto', 'evento' => 'detectado']],
                    ];
                    continue;
                }

                $registro = &$this->datos['hallazgos'][$id];
                $estadoAnterior = $registro['estado'];
                $registro['hallazgo'] = $h->aArray();
                $registro['actualizado'] = $ahora;
                if ($estadoAnterior === 'corregido') {
                    $registro['estado'] = 'reabierto';
                    $registro['historial'][] = ['fecha' => $ahora, 'estado' => 'reabierto', 'evento' => 'detectado de nuevo'];
                    if (count($registro['historial']) > 1000) $registro['historial'] = array_slice($registro['historial'], -1000);
                } elseif ($estadoAnterior === 'aceptado') {
                    // Una entrada por ejecución haría crecer el registro sin límite: se actualiza la última.
                    $repetido = 'riesgo aceptado detectado de nuevo';
                    $ultimo = array_key_last($registro['historial']);
                    if ($ultimo !== null && ($registro['historial'][$ultimo]['evento'] ?? null) === $repetido) {
                        $registro['historial'][$ultimo]['fecha'] = $ahora;
                    } else {
                        $registro['historial'][] = ['fecha' => $ahora, 'estado' => 'aceptado', 'evento' => $repetido];
                    }
                    if (count($registro['historial']) > 1000) $registro['historial'] = array_slice($registro['historial'], -1000);
                }
                unset($registro);
            }

            if ($auditoriaCompleta && $mismoAlcanceCompleto) {
                foreach ($this->datos['hallazgos'] as $id => &$registro) {
                     $ficheroHallazgo = $registro['hallazgo']['fichero'] ?? '';
                    $fueraDeAlcance = !$incluirTests && is_string($ficheroHallazgo)
                        && ($ficheroHallazgo === 'tests' || str_starts_with($ficheroHallazgo, 'tests/'));
                    if (!isset($vistos[$id]) && !$fueraDeAlcance
                        && !in_array($registro['estado'], ['corregido', 'aceptado'], true)) {
                        $registro['estado'] = 'corregido';
                        $registro['actualizado'] = $ahora;
                        $registro['historial'][] = ['fecha' => $ahora, 'estado' => 'corregido', 'evento' => 'ausente en auditoría completa'];
                        if (count($registro['historial']) > 1000) {
                            $registro['historial'] = array_slice($registro['historial'], -1000);
                        }
                    }
                }
                unset($registro);
            }

            $this->datos['proyecto_id'] = $this->proyectoId;
            $this->datos['alcance'] = $alcance;
            if ($auditoriaCompleta) $this->datos['alcance_completo'] = $alcance;
            $this->datos['ultima_auditoria'] = $ahora;
            $this->datos['auditoria_completa'] = $auditoriaCompleta;
            $this->guardar();
            return $this->datos['hallazgos'];
        });
    }

    /** @return array<string,mixed> */
    public function cambiarEstado(string $id, string $estado, ?string $nota = null, ?string $responsable = null): array
    {
        if (!in_array($estado, self::ESTADOS, true)) {
            throw new \InvalidArgumentException('Estado no válido. Usa: ' . implode(', ', self::ESTADOS));
        }
        return $this->bloqueado(function () use ($id, $estado, $nota, $responsable): array {
            $this->datos = $this->leer();
            if (!isset($this->datos['hallazgos'][$id])) {
                throw new \InvalidArgumentException('No existe un hallazgo con ese identificador en el registro del proyecto.');
            }
            $ahora = date(DATE_ATOM);
            $registro = &$this->datos['hallazgos'][$id];
            $registro['estado'] = $estado;
            $registro['actualizado'] = $ahora;
            if ($responsable !== null) {
                $registro['responsable'] = self::limpiar($responsable, 120);
            }
            $evento = ['fecha' => $ahora, 'estado' => $estado, 'evento' => 'cambio manual'];
            if ($nota !== null && trim($nota) !== '') {
                $evento['nota'] = self::limpiar($nota, 1000);
            }
            if ($responsable !== null) {
                $evento['responsable'] = $registro['responsable'];
            }
            $registro['historial'][] = $evento;
            if (count($registro['historial']) > 1000) $registro['historial'] = array_slice($registro['historial'], -1000);
            unset($registro);
            $this->guardar();
            return $this->datos['hallazgos'][$id];
        });
    }

    /** @return array<string,array<string,mixed>> */
    public function registros(): array
    {
        return $this->datos['hallazgos'];
    }

    private function leer(): array
    {
        if (is_link(dirname($this->fichero))) {
            throw new \RuntimeException('El directorio de seguimiento no puede ser un enlace simbólico.');
        }
        if (!file_exists($this->fichero)) {
            return ['schema' => 1, 'proyecto_id' => $this->proyectoId, 'alcance' => null, 'alcance_completo' => null, 'ultima_auditoria' => null, 'auditoria_completa' => false, 'hallazgos' => []];
        }
        if (is_link($this->fichero)) {
            throw new \RuntimeException('El registro de seguimiento no puede ser un enlace simbólico.');
        }
        $handle = @fopen($this->fichero, 'rb');
        if ($handle === false) {
            throw new \RuntimeException('No se pudo abrir el registro de seguimiento.');
        }
        try {
            // Compara el fichero abierto con lstat para detectar sustituciones por symlink
            // entre la comprobación inicial y fopen().
            $abierto = fstat($handle);
            $ruta = lstat($this->fichero);
            if ($abierto === false || $ruta === false
                || (($abierto['mode'] & 0170000) !== 0100000)
                || (($ruta['mode'] & 0170000) !== 0100000)
                || $abierto['dev'] !== $ruta['dev'] || $abierto['ino'] !== $ruta['ino']
                || $abierto['size'] > self::MAX_BYTES) {
                throw new \RuntimeException('El registro de seguimiento no es un fichero regular válido o supera el tamaño permitido.');
            }
            if (!@chmod($this->fichero, 0600) || !Permisos::privados($this->fichero)) {
                throw new \RuntimeException('El registro de seguimiento no tiene permisos privados.');
            }
            $contenido = stream_get_contents($handle, self::MAX_BYTES + 1);
            if ($contenido === false || strlen($contenido) > self::MAX_BYTES) {
                throw new \RuntimeException('No se pudo leer el registro de seguimiento dentro del límite permitido.');
            }
        } finally {
            fclose($handle);
        }
        try {
            $datos = json_decode($contenido, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \RuntimeException('El registro de seguimiento contiene JSON inválido.', 0, $e);
        }
        if (!is_array($datos) || ($datos['schema'] ?? null) !== 1
            || ($datos['proyecto_id'] ?? null) !== $this->proyectoId
            || !isset($datos['hallazgos']) || !is_array($datos['hallazgos'])) {
            throw new \RuntimeException('El registro de seguimiento tiene una estructura incompatible o pertenece a otro proyecto.');
        }
        foreach ($datos['hallazgos'] as $id => $registro) {
            if (!is_string($id) || !preg_match('/^[a-f0-9]{24}$/D', $id)
                || !is_array($registro) || !in_array($registro['estado'] ?? null, self::ESTADOS, true)
                || !isset($registro['historial']) || !is_array($registro['historial'])) {
                throw new \RuntimeException('El registro de seguimiento contiene un hallazgo inválido.');
            }
        }
        return $datos;
    }

    private function guardar(): void
    {
        $directorio = dirname($this->fichero);
        if (!is_dir($directorio) && !@mkdir($directorio, 0700, true) && !is_dir($directorio)) {
            throw new \RuntimeException('No se pudo crear el directorio privado de seguimiento.');
        }
        if (is_link($directorio)) throw new \RuntimeException('El directorio de seguimiento no puede ser un enlace simbólico.');
        if (!@chmod($directorio, 0700) || !Permisos::privados($directorio)) throw new \RuntimeException('No se pudieron asegurar los permisos del directorio de seguimiento.');
        $temporal = tempnam($directorio, '.seguimiento-');
        if ($temporal === false) {
            throw new \RuntimeException('No se pudo crear el fichero temporal de seguimiento.');
        }
        try {
            $json = json_encode($this->datos, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . "\n";
            if (strlen($json) > self::MAX_BYTES) {
                // Publicarlo dejaría un registro que ya no se podría volver a leer.
                throw new \RuntimeException('El registro de seguimiento supera el tamaño permitido; se conserva la versión anterior.');
            }
            if (@chmod($temporal, 0600) === false || file_put_contents($temporal, $json, LOCK_EX) === false || !@chmod($temporal, 0600)) {
                throw new \RuntimeException('No se pudo escribir el registro de seguimiento con permisos privados.');
            }
            if (!@rename($temporal, $this->fichero) || is_link($this->fichero)
                || !is_file($this->fichero) || !Permisos::privados($this->fichero)) {
                throw new \RuntimeException('No se pudo publicar el registro de seguimiento con permisos privados.');
            }
        } finally {
            if (is_file($temporal)) {
                @unlink($temporal);
            }
        }
    }

    private function bloqueado(callable $accion): mixed
    {
        $directorio = dirname($this->fichero);
        if (!is_dir($directorio) && !@mkdir($directorio, 0700, true) && !is_dir($directorio)) {
            throw new \RuntimeException('No se pudo crear el directorio privado de seguimiento.');
        }
        if (is_link($directorio)) throw new \RuntimeException('El directorio de seguimiento no puede ser un enlace simbólico.');
        if (!@chmod($directorio, 0700) || !Permisos::privados($directorio)) throw new \RuntimeException('No se pudieron asegurar los permisos del directorio de seguimiento.');
        $lockPath = $this->fichero . '.lock';
        if (is_link($lockPath)) {
            throw new \RuntimeException('El bloqueo del seguimiento no puede ser un enlace simbólico.');
        }
        $lock = @fopen($lockPath, 'c+b');
        if ($lock === false) {
            throw new \RuntimeException('No se pudo abrir el bloqueo del seguimiento.');
        }
        $abierto = fstat($lock);
        $ruta = lstat($lockPath);
        if ($abierto === false || $ruta === false
            || (($abierto['mode'] & 0170000) !== 0100000)
            || (($ruta['mode'] & 0170000) !== 0100000)
            || $abierto['dev'] !== $ruta['dev'] || $abierto['ino'] !== $ruta['ino']) {
            fclose($lock);
            throw new \RuntimeException('El bloqueo no es un fichero regular seguro.');
        }
        if (!@chmod($lockPath, 0600) || !Permisos::privados($lockPath)) {
            fclose($lock);
            throw new \RuntimeException('No se pudieron asegurar los permisos del bloqueo de seguimiento.');
        }
        try {
            if (!flock($lock, LOCK_EX)) {
                throw new \RuntimeException('No se pudo bloquear el registro de seguimiento.');
            }
            return $accion();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function limpiar(string $texto, int $max): string
    {
        $texto = SanitizadorSalida::texto($texto);
        // Corta por caracteres completos para no dejar UTF-8 inválido al final.
        return preg_match('/^.{0,' . $max . '}/us', $texto, $m) === 1 ? $m[0] : substr($texto, 0, $max);
    }
}
