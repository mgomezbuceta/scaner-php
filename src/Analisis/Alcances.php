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

    public function nivelDe(string $variable): ?Nivel
    {
        return $this->actual()[$variable] ?? null;
    }
}
