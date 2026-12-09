<?php
declare(strict_types=1);

namespace ScanerPhp\Analisis;

/** Pila de ámbitos (función/método/closure) con el nivel de contaminación de cada variable. */
final class Alcances
{
    /** @var list<array<string,Nivel>> */
    private array $pila = [[]];
    /** @var list<array<string,Nivel>> nivel de las CLAVES de las variables array */
    private array $claves = [[]];
    /** @var array<string,Nivel> estado de propiedades de instancia por clase y nombre */
    private array $propiedades = [];

    public function abrir(array $heredadas = [], array $clavesHeredadas = []): void
    {
        $this->pila[] = $heredadas;
        $this->claves[] = $clavesHeredadas;
    }

    public function cerrar(): void
    {
        if (count($this->pila) > 1) {
            array_pop($this->pila);
            array_pop($this->claves);
        }
    }

    /** @return array<string,Nivel> */
    public function clavesActuales(): array
    {
        return $this->claves[array_key_last($this->claves)];
    }

    public function asignarClaves(string $variable, Nivel $nivel): void
    {
        $this->claves[array_key_last($this->claves)][$variable] = $nivel;
    }

    public function elevarClaves(string $variable, Nivel $nivel): void
    {
        $actual = $this->nivelClavesDe($variable) ?? Nivel::SEGURO;
        $this->asignarClaves($variable, Nivel::max($actual, $nivel));
    }

    public function nivelClavesDe(string $variable): ?Nivel
    {
        return $this->clavesActuales()[$variable] ?? null;
    }

    public function asignarPropiedad(string $clave, Nivel $nivel): void
    {
        $this->propiedades[$clave] = $nivel;
    }

    public function elevarPropiedad(string $clave, Nivel $nivel): void
    {
        $actual = $this->propiedades[$clave] ?? Nivel::SEGURO;
        $this->propiedades[$clave] = Nivel::max($actual, $nivel);
    }

    public function nivelPropiedad(string $clave): ?Nivel
    {
        return $this->propiedades[$clave] ?? null;
    }

    /**
     * Ensanchamiento de seguridad si un análisis iterativo alcanza su límite.
     * Evita que una propagación no convergida se interprete como segura.
     */
    public function contaminarTodo(): void
    {
        foreach ($this->pila as &$ambito) {
            foreach ($ambito as $nombre => $nivel) {
                $ambito[$nombre] = Nivel::CONTAMINADO;
            }
        }
        unset($ambito);

        foreach ($this->claves as &$ambitoClaves) {
            foreach ($ambitoClaves as $nombre => $nivel) {
                $ambitoClaves[$nombre] = Nivel::CONTAMINADO;
            }
        }
        unset($ambitoClaves);

        foreach ($this->propiedades as $nombre => $nivel) {
            $this->propiedades[$nombre] = Nivel::CONTAMINADO;
        }
    }

    /** @return array<string,Nivel> */
    public function actual(): array
    {
        return $this->pila[array_key_last($this->pila)];
    }

    public function asignar(string $variable, Nivel $nivel): void
    {
        $this->pila[array_key_last($this->pila)][$variable] = $nivel;
    }

    public function elevar(string $variable, Nivel $nivel): void
    {
        $actual = $this->nivelDe($variable) ?? Nivel::SEGURO;
        $this->asignar($variable, Nivel::max($actual, $nivel));
    }


    /**
     * @return array{variables:array<string,Nivel>,claves:array<string,Nivel>}
     */
    public function capturar(): array
    {
        return ['variables' => $this->actual(), 'claves' => $this->clavesActuales(), 'propiedades' => $this->propiedades];
    }

    /**
     * @param array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades?:array<string,Nivel>} $estado
     */
    public function restaurar(array $estado): void
    {
        $indice = array_key_last($this->pila);
        $this->pila[$indice] = $estado['variables'];
        $this->claves[$indice] = $estado['claves'];
        if (isset($estado['propiedades'])) {
            $this->propiedades = $estado['propiedades'];
        }
    }

    /**
     * Une caminos alternativos: una variable ausente en algún camino queda desconocida,
     * nunca se considera segura por defecto.
     *
     * @param list<array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades?:array<string,Nivel>}> $estados
     */
    public function fusionar(array $estados): void
    {
        if ($estados === []) {
            return;
        }

        $variables = [];
        $claves = [];
        $propiedades = [];
        foreach ($estados as $estado) {
            foreach ($estado['variables'] as $nombre => $nivel) {
                $variables[$nombre][] = $nivel;
            }
            foreach ($estado['claves'] as $nombre => $nivel) {
                $claves[$nombre][] = $nivel;
            }
            foreach ($estado['propiedades'] ?? [] as $nombre => $nivel) {
                $propiedades[$nombre][] = $nivel;
            }
        }

        $unidas = [];
        foreach ($variables as $nombre => $niveles) {
            $unidas[$nombre] = count($niveles) === count($estados)
                ? Nivel::max(...$niveles)
                : Nivel::max(...array_merge($niveles, [Nivel::DESCONOCIDO]));
        }
        $clavesUnidas = [];
        foreach ($claves as $nombre => $niveles) {
            $clavesUnidas[$nombre] = count($niveles) === count($estados)
                ? Nivel::max(...$niveles)
                : Nivel::max(...array_merge($niveles, [Nivel::DESCONOCIDO]));
        }

        $propiedadesUnidas = [];
        foreach ($propiedades as $nombre => $niveles) {
            $propiedadesUnidas[$nombre] = count($niveles) === count($estados)
                ? Nivel::max(...$niveles)
                : Nivel::max(...array_merge($niveles, [Nivel::DESCONOCIDO]));
        }

        $this->restaurar(['variables' => $unidas, 'claves' => $clavesUnidas, 'propiedades' => $propiedadesUnidas]);
    }

    public function nivelDe(string $variable): ?Nivel
    {
        return $this->actual()[$variable] ?? null;
    }
}
