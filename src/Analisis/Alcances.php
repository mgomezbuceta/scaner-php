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
    /** @var array<string,string> identidad abstracta de objetos por variable local */
    private array $objetos = [[]];

    public function abrir(array $heredadas = [], array $clavesHeredadas = [], array $objetosHeredados = []): void
    {
        $this->pila[] = $heredadas;
        $this->claves[] = $clavesHeredadas;
        $this->objetos[] = $objetosHeredados;
    }

    public function cerrar(): void
    {
        if (count($this->pila) > 1) {
            array_pop($this->pila);
            array_pop($this->claves);
            array_pop($this->objetos);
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

    public function asignarObjeto(string $variable, string $identidad): void
    {
        $this->objetos[array_key_last($this->objetos)][$variable] = $identidad;
    }

    public function quitarObjeto(string $variable): void
    {
        unset($this->objetos[array_key_last($this->objetos)][$variable]);
    }

    public function identidadObjeto(string $variable): ?string
    {
        return $this->objetos[array_key_last($this->objetos)][$variable] ?? null;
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
        $indice = array_key_last($this->pila);
        foreach ($this->pila[$indice] as $nombre => $nivel) {
            $this->pila[$indice][$nombre] = Nivel::CONTAMINADO;
        }

        $indiceClaves = array_key_last($this->claves);
        foreach ($this->claves[$indiceClaves] as $nombre => $nivel) {
            $this->claves[$indiceClaves][$nombre] = Nivel::CONTAMINADO;
        }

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
        return ['variables' => $this->actual(), 'claves' => $this->clavesActuales(), 'propiedades' => $this->propiedades, 'objetos' => $this->objetos[array_key_last($this->objetos)]];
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
        if (isset($estado['objetos'])) {
            $this->objetos[array_key_last($this->objetos)] = $estado['objetos'];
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
        $objetos = [];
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
            foreach ($estado['objetos'] ?? [] as $variable => $identidad) {
                $objetos[$variable][] = $identidad;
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

        $objetosUnidos = [];
        foreach ($objetos as $variable => $identidades) {
            if (count($identidades) === count($estados) && count(array_unique($identidades)) === 1) {
                $objetosUnidos[$variable] = $identidades[0];
            }
        }

        $this->restaurar(['variables' => $unidas, 'claves' => $clavesUnidas, 'propiedades' => $propiedadesUnidas, 'objetos' => $objetosUnidos]);
    }

    public function nivelDe(string $variable): ?Nivel
    {
        return $this->actual()[$variable] ?? null;
    }
}
