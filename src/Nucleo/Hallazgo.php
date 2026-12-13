<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

final class Hallazgo
{
    public function __construct(
        public readonly string $regla,
        public readonly string $titulo,
        public readonly Severidad $severidad,
        public readonly string $fichero,
        public readonly int $linea,
        public readonly string $descripcion,
        public readonly string $recomendacion,
        public readonly string $fragmento = '',
        public readonly Certeza $certeza = Certeza::POTENCIAL,
        public readonly TipoHallazgo $tipo = TipoHallazgo::VULNERABILIDAD,
        public readonly string $impacto = '',
        public readonly string $validacion = '',
        public readonly string $identidad = '',
    ) {
    }

    /** Huella independiente del número de línea, para la baseline. */
    public function huella(): string
    {
        $fragmento = preg_replace('/\s+/', ' ', trim($this->fragmento)) ?? '';
        return sha1($this->regla . '|' . $this->fichero . '|' . $fragmento . '|' . $this->descripcion);
    }

    public function impactoInforme(): string
    {
        return match ($this->tipo) {
            TipoHallazgo::RECOMENDACION => 'Medida preventiva de defensa en profundidad; este aviso no demuestra por sí mismo una vulnerabilidad explotable.',
            TipoHallazgo::RIESGO_CONFIGURACION => 'La configuración puede debilitar una defensa y ampliar la superficie de ataque. El impacto depende de que esté activa y expuesta en el entorno real.',
            TipoHallazgo::VULNERABILIDAD => 'Si el flujo es alcanzable y controlable por un atacante, puede afectar a la confidencialidad, integridad o disponibilidad. La consecuencia concreta depende del contexto y los permisos.',
        };
    }

    public function validacionInforme(): string
    {
        return match ($this->tipo) {
            TipoHallazgo::RECOMENDACION => 'Comprueba si la medida ya está aplicada en el framework, proxy o servidor antes de cerrar el aviso.',
            TipoHallazgo::RIESGO_CONFIGURACION => 'Confirma la configuración efectiva en el entorno desplegado y verifica si existe una defensa equivalente en otra capa.',
            TipoHallazgo::VULNERABILIDAD => 'Revisa la alcanzabilidad, el origen de los datos y los controles previos. Valida con una prueba controlada en un entorno no productivo.',
        };
    }

    /** Devuelve solo una ubicación relativa apta para exportar. */
    public function ficheroInforme(): string
    {
        $fichero = SanitizadorSalida::texto($this->fichero);
        if ($fichero === '' || str_starts_with($fichero, '/') || str_starts_with($fichero, '\\')
            || preg_match('/^[A-Za-z]:/', $fichero)
            || preg_match('#(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)#', $fichero)) {
            return '[ruta omitida]';
        }
        return $fichero;
    }

    public function aArray(): array
    {
        return [
            'id' => Seguimiento::idHallazgo($this),
            'regla' => SanitizadorSalida::texto($this->regla),
            'titulo' => SanitizadorSalida::texto($this->titulo),
            'severidad' => strtolower($this->severidad->name),
            'certeza' => $this->certeza->value,
            'tipo' => $this->tipo->value,
            'fichero' => $this->ficheroInforme(),
            'linea' => $this->linea,
            'descripcion' => SanitizadorSalida::texto($this->descripcion),
            'escenario' => SanitizadorSalida::texto($this->descripcion),
            'impacto' => SanitizadorSalida::texto($this->impacto !== '' ? $this->impacto : $this->impactoInforme()),
            'validacion' => SanitizadorSalida::texto($this->validacion !== '' ? $this->validacion : $this->validacionInforme()),
            'recomendacion' => SanitizadorSalida::texto($this->recomendacion),
            'solucion' => SanitizadorSalida::texto($this->recomendacion),
            'fragmento' => '',
            'huella' => Seguimiento::idHallazgo($this),
        ];
    }
}
