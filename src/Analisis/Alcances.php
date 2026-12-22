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
    /** @var list<list<list<string>>> grupos de variables que comparten referencia */
    private array $referencias = [[]];
    /** @var list<array<string,array<string,Nivel>>> nivel de cada variable tras escaparla para un contexto (html, shell, objeto) */
    private array $contextos = [[]];
    /** @var list<array<string,Nivel>> ubicaciones '@array:' del ámbito exterior, apartadas mientras se analiza el interior */
    private array $dimensionesExteriores = [];

    public function abrir(array $heredadas = [], array $clavesHeredadas = [], array $objetosHeredados = [], array $referenciasHeredadas = [], array $contextosHeredados = []): void
    {
        $this->pila[] = $heredadas;
        $this->claves[] = $clavesHeredadas;
        $this->objetos[] = $objetosHeredados;
        $this->referencias[] = $referenciasHeredadas;
        $this->contextos[] = $contextosHeredados;
        // Las claves literales de un array pertenecen a una variable local: no pueden
        // filtrarse a otra función que use el mismo nombre de variable.
        $this->dimensionesExteriores[] = $this->extraerDimensiones();
    }

    public function cerrar(): void
    {
        if (count($this->pila) > 1) {
            array_pop($this->pila);
            array_pop($this->claves);
            array_pop($this->objetos);
            array_pop($this->referencias);
            array_pop($this->contextos);
            $this->extraerDimensiones();
            $this->propiedades = array_merge($this->propiedades, array_pop($this->dimensionesExteriores) ?? []);
        }
    }

    /** @return array<string,Nivel> ubicaciones retiradas del estado */
    private function extraerDimensiones(): array
    {
        $dimensiones = array_filter($this->propiedades, fn (string $n): bool => str_starts_with($n, '@array:'), ARRAY_FILTER_USE_KEY);
        $this->propiedades = array_diff_key($this->propiedades, $dimensiones);
        return $dimensiones;
    }

    /** Olvida lo que se sabía de las claves de un array cuya variable se sobrescribe por completo. */
    public function olvidarDimensiones(string $variable): void
    {
        foreach ($this->grupoReferencia($variable) as $alias) {
            foreach (array_keys($this->propiedades) as $nombre) {
                if (str_starts_with($nombre, '@array:' . $alias . ':')) {
                    unset($this->propiedades[$nombre]);
                }
            }
        }
    }

    /** Una escritura en una clave desconocida puede afectar a cualquiera de las claves conocidas. */
    public function elevarDimensiones(string $variable, Nivel $nivel): void
    {
        foreach ($this->grupoReferencia($variable) as $alias) {
            foreach ($this->propiedades as $nombre => $actual) {
                if (str_starts_with($nombre, '@array:' . $alias . ':')) {
                    $this->propiedades[$nombre] = Nivel::max($actual, $nivel);
                }
            }
        }
    }

    /** Ajusta las claves contenedoras y contenidas en la dimensión que se acaba de escribir. */
    public function propagarDimension(string $clave, Nivel $nivel, bool $acumular): void
    {
        $raiz = substr($clave, 0, -1);
        foreach ($this->propiedades as $nombre => $actual) {
            if (!str_starts_with($nombre, '@array:') || $nombre === $clave) {
                continue;
            }
            if (str_starts_with($nombre, $raiz . ',')) {
                if ($acumular) {
                    $this->propiedades[$nombre] = Nivel::max($actual, $nivel);
                } else {
                    unset($this->propiedades[$nombre]);
                }
            } elseif (str_starts_with($clave, substr($nombre, 0, -1) . ',')) {
                $this->propiedades[$nombre] = Nivel::max($actual, $nivel);
            }
        }
    }

    /** @return array<string,Nivel> */
    public function propiedadesConPrefijo(string $prefijo): array
    {
        return array_filter($this->propiedades, fn (string $n): bool => str_starts_with($n, $prefijo), ARRAY_FILTER_USE_KEY);
    }

    public function asignarContexto(string $variable, string $contexto, Nivel $nivel): void
    {
        $indice = array_key_last($this->contextos);
        foreach ($this->grupoReferencia($variable) as $alias) {
            $this->contextos[$indice][$alias][$contexto] = $nivel;
        }
    }

    public function olvidarContextos(string $variable): void
    {
        unset($this->contextos[array_key_last($this->contextos)][$variable]);
    }

    public function nivelContexto(string $variable, string $contexto): ?Nivel
    {
        return $this->contextos[array_key_last($this->contextos)][$variable][$contexto] ?? null;
    }

    /** @return array<string,Nivel> */
    public function clavesActuales(): array
    {
        return $this->claves[array_key_last($this->claves)];
    }

    public function asignarClaves(string $variable, Nivel $nivel): void
    {
        $indice = array_key_last($this->claves);
        $grupo = $this->grupoReferencia($variable);
        foreach ($grupo as $alias) {
            $this->claves[$indice][$alias] = $nivel;
        }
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
        $indice = array_key_last($this->objetos);
        foreach ($this->grupoReferencia($variable) as $alias) {
            $this->objetos[$indice][$alias] = $identidad;
        }
    }

    public function quitarObjeto(string $variable): void
    {
        $indice = array_key_last($this->objetos);
        foreach ($this->grupoReferencia($variable) as $alias) {
            unset($this->objetos[$indice][$alias]);
        }
    }

    public function identidadObjeto(string $variable): ?string
    {
        return $this->objetos[array_key_last($this->objetos)][$variable] ?? null;
    }

    public function asignarPropiedad(string $clave, Nivel $nivel): void
    {
        $indice = array_key_last($this->pila);
        foreach ($this->grupoReferencia('@propiedad:' . $clave) as $alias) {
            if (str_starts_with($alias, '@propiedad:')) {
                $this->propiedades[substr($alias, strlen('@propiedad:'))] = $nivel;
            } else {
                $this->pila[$indice][$alias] = $nivel;
                unset($this->contextos[$indice][$alias]);
            }
        }
    }

    public function elevarPropiedad(string $clave, Nivel $nivel): void
    {
        $actual = $this->nivelPropiedad($clave) ?? Nivel::SEGURO;
        $this->asignarPropiedad($clave, Nivel::max($actual, $nivel));
    }

    public function nivelPropiedad(string $clave): ?Nivel
    {
        $niveles = [];
        foreach ($this->grupoReferencia('@propiedad:' . $clave) as $alias) {
            if (str_starts_with($alias, '@propiedad:')) {
                if (isset($this->propiedades[substr($alias, strlen('@propiedad:'))])) {
                    $niveles[] = $this->propiedades[substr($alias, strlen('@propiedad:'))];
                }
            } else {
                $nivel = $this->nivelDe($alias);
                if ($nivel !== null) {
                    $niveles[] = $nivel;
                }
            }
        }
        return $niveles === [] ? null : Nivel::max(...$niveles);
    }

    /**
     * Ensanchamiento de seguridad si un análisis iterativo alcanza su límite.
     * Evita que una propagación no convergida se interprete como segura.
     */
    /** Eleva a contaminado el estado de las propiedades conocidas de una instancia. */
    public function contaminarPropiedadesObjeto(string $identidad): void
    {
        $prefijo = strtolower($identidad . '::$objeto->');
        foreach ($this->propiedades as $nombre => $_nivel) {
            if (str_starts_with(strtolower($nombre), $prefijo)) {
                $this->propiedades[$nombre] = Nivel::CONTAMINADO;
            }
        }
    }

    /** Eleva a contaminado todas las propiedades de instancia conocidas en el ámbito. */
    public function contaminarPropiedades(): void
    {
        foreach ($this->propiedades as $nombre => $_nivel) {
            $this->propiedades[$nombre] = Nivel::CONTAMINADO;
        }
    }

    public function contaminarTodo(): void
    {
        $indice = array_key_last($this->pila);
        foreach ($this->pila[$indice] as $nombre => $nivel) {
            $this->pila[$indice][$nombre] = Nivel::CONTAMINADO;
        }
        $this->contextos[$indice] = [];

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
        $indice = array_key_last($this->pila);
        foreach ($this->grupoReferencia($variable) as $alias) {
            if (str_starts_with($alias, '@propiedad:')) {
                $this->propiedades[substr($alias, strlen('@propiedad:'))] = $nivel;
            } else {
                $this->pila[$indice][$alias] = $nivel;
                unset($this->contextos[$indice][$alias]);
            }
        }
    }

    /** Une dos variables en un mismo grupo de referencia PHP. */
    public function enlazarReferencia(string $destino, string $origen): void
    {
        if ($destino === $origen) {
            return;
        }

        $grupoOrigen = $this->grupoReferencia($origen);
        $grupoDestino = $this->grupoReferencia($destino);
        if (array_intersect($grupoDestino, $grupoOrigen) !== []) {
            return;
        }

        // La variable destino abandona su referencia anterior antes de enlazarse.
        $indice = array_key_last($this->referencias);
        $restantes = array_values(array_diff($grupoDestino, [$destino]));
        $grupos = [];
        foreach ($this->referencias[$indice] as $existente) {
            if (in_array($destino, $existente, true)) {
                if (count($restantes) > 1) {
                    $grupos[] = $restantes;
                }
                continue;
            }
            $grupos[] = $existente;
        }
        $grupoNuevo = array_values(array_unique(array_merge([$destino], $grupoOrigen)));
        if (count($grupoNuevo) > 1) {
            $grupos[] = $grupoNuevo;
        }
        $this->referencias[$indice] = $grupos;
    }

    /** @return list<string> */
    private function grupoReferencia(string $variable): array
    {
        foreach ($this->referencias[array_key_last($this->referencias)] as $grupo) {
            if (in_array($variable, $grupo, true)) {
                return $grupo;
            }
        }
        return [$variable];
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
        return ['variables' => $this->actual(), 'claves' => $this->clavesActuales(), 'propiedades' => $this->propiedades, 'objetos' => $this->objetos[array_key_last($this->objetos)], 'referencias' => $this->referencias[array_key_last($this->referencias)], 'contextos' => $this->contextos[array_key_last($this->contextos)]];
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
        if (isset($estado['referencias'])) {
            $this->referencias[array_key_last($this->referencias)] = $estado['referencias'];
        }
        $this->contextos[array_key_last($this->contextos)] = $estado['contextos'] ?? [];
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
        $referencias = [];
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
            foreach ($estado['referencias'] ?? [] as $grupo) {
                $referencias[] = $grupo;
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
            if (str_starts_with($nombre, '@array:') && count($niveles) !== count($estados)) {
                continue; // en algún camino manda el nivel del array completo
            }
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

        // La unión de caminos usa may-alias: si dos variables comparten referencia
        // en cualquier camino, las tratamos como alias para no perder contaminación.
        $gruposUnidos = [];
        foreach ($referencias as $grupo) {
            $grupo = array_values(array_unique($grupo));
            foreach ($gruposUnidos as $i => $existente) {
                if (array_intersect($existente, $grupo) !== []) {
                    $grupo = array_values(array_unique(array_merge($grupo, $existente)));
                    unset($gruposUnidos[$i]);
                }
            }
            $gruposUnidos[] = $grupo;
        }
        $this->restaurar(['variables' => $unidas, 'claves' => $clavesUnidas, 'propiedades' => $propiedadesUnidas, 'objetos' => $objetosUnidos, 'referencias' => array_values($gruposUnidos), 'contextos' => $this->fusionarContextos($estados)]);
        // En una unión may-alias, el valor de cualquiera de los miembros puede
        // proceder del mismo contenedor: sincronizamos el nivel conservador.
        foreach ($gruposUnidos as $grupo) {
            $nivelGrupo = Nivel::max(...array_map(
                fn (string $nombre): Nivel => $this->nivelDe($nombre) ?? Nivel::DESCONOCIDO,
                $grupo
            ));
            $nivelClavesGrupo = Nivel::max(...array_map(
                fn (string $nombre): Nivel => $this->nivelClavesDe($nombre) ?? Nivel::SEGURO,
                $grupo
            ));
            foreach ($grupo as $nombre) {
                $this->asignar($nombre, $nivelGrupo);
                $this->asignarClaves($nombre, $nivelClavesGrupo);
            }
        }
    }

    /**
     * Un escape solo sobrevive a la unión si es válido en todos los caminos.
     * @return array<string,array<string,Nivel>>
     */
    private function fusionarContextos(array $estados): array
    {
        $unidos = [];
        foreach ($estados as $estado) {
            foreach ($estado['contextos'] ?? [] as $variable => $contextos) {
                foreach ($contextos as $contexto => $nivel) {
                    if (isset($unidos[$variable][$contexto])) {
                        continue;
                    }
                    if ($contexto === 'objeto') {
                        $unidos[$variable][$contexto] = $nivel; // marca de origen: basta con un camino
                        continue;
                    }
                    $unidos[$variable][$contexto] = Nivel::max(...array_map(
                        fn (array $e): Nivel => $e['contextos'][$variable][$contexto]
                            ?? $e['variables'][$variable] ?? Nivel::DESCONOCIDO,
                        $estados
                    ));
                }
            }
        }
        return $unidos;
    }

    public function nivelDe(string $variable): ?Nivel
    {
        return $this->actual()[$variable] ?? null;
    }
}
