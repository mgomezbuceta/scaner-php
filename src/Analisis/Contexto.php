<?php
declare(strict_types=1);

namespace ScanerPhp\Analisis;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Proyecto;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;
use ScanerPhp\Reglas\ReglaCodigo;

/** Estado del análisis de un fichero, compartido por todas las reglas de código. */
final class Contexto
{
    /** @var list<Hallazgo> */
    private array $hallazgos = [];
    /** @var list<string> */
    private array $lineas;
    /** @var list<array{nombre:string,padre:?string}> */
    private array $clases = [];
    /** @var list<string> */
    private array $metodos = [];

    public readonly Alcances $alcances;
    public readonly Clasificador $clasificador;

    public function __construct(
        public readonly Proyecto $proyecto,
        public readonly string $fichero,
        private readonly string $codigo,
        public readonly ?IndiceMetodos $indiceMetodos = null,
    ) {
        $this->lineas = preg_split('/\R/', $codigo) ?: [];
        $this->alcances = new Alcances();
        $this->clasificador = new Clasificador($this->alcances, $indiceMetodos);
    }

    public function esPlantilla(): bool
    {
        if ($this->proyecto->esCake()) {
            return str_starts_with($this->fichero, 'templates/') || str_contains($this->fichero, '/templates/');
        }
        return false;
    }

    public function entrarClase(string $nombre, ?string $padre): void
    {
        $this->clases[] = ['nombre' => $nombre, 'padre' => $padre];
        $this->clasificador->establecerClaseActual($nombre);
    }

    public function salirClase(): void
    {
        array_pop($this->clases);
        $this->clasificador->establecerClaseActual($this->claseActual());
    }

    public function claseActual(): ?string
    {
        return $this->clases === [] ? null : $this->clases[array_key_last($this->clases)]['nombre'];
    }

    public function padreActual(): ?string
    {
        return $this->clases === [] ? null : $this->clases[array_key_last($this->clases)]['padre'];
    }

    public function entrarMetodo(string $metodo): void
    {
        $this->metodos[] = strtolower($metodo);
    }

    public function salirMetodo(): void
    {
        array_pop($this->metodos);
    }

    public function metodoActual(): ?string
    {
        return $this->metodos === [] ? null : $this->metodos[array_key_last($this->metodos)];
    }

    public function clavePropiedad(string $propiedad): ?string
    {
        $clase = $this->claseActual();
        return $clase === null ? null : strtolower($clase . '::$this->' . $propiedad);
    }

    public function enControlador(): bool
    {
        $clase = $this->claseActual();
        return $clase !== null && str_ends_with($clase, 'Controller');
    }

    public function nivel(?Node $nodo, array $saneadores = []): Nivel
    {
        return $this->clasificador->nivel($nodo, $saneadores);
    }

    /**
     * Clasifica el contexto de salida usando únicamente el marcado previo al nodo.
     * No interpreta HTML completo: devuelve desconocido cuando no hay evidencia suficiente.
     */
    public function contextoSalida(int $posicion): string
    {
        $antes = $posicion >= 0 ? substr($this->codigo, 0, $posicion) : '';
        $script = strripos($antes, '<script');
        $finScript = strripos($antes, '</script');
        if ($script !== false && ($finScript === false || $script > $finScript)) {
            return 'javascript';
        }
        $style = strripos($antes, '<style');
        $finStyle = strripos($antes, '</style');
        if ($style !== false && ($finStyle === false || $style > $finStyle)) {
            return 'css';
        }

        $apertura = strrpos($antes, '<');
        $cierre = strrpos($antes, '>');
        if ($apertura !== false && ($cierre === false || $apertura > $cierre)) {
            $atributo = substr($antes, $apertura);
            if (preg_match('/\b(?:href|src|action|formaction|xlink:href)\s*=\s*["\'][^"\']*$/i', $atributo)) {
                return 'url';
            }
            if (preg_match('/\bstyle\s*=\s*["\'][^"\']*$/i', $atributo)) {
                return 'css';
            }
            if (preg_match('/\b[a-z_:][a-z0-9_:.-]*\s*=\s*["\'][^"\']*$/i', $atributo)) {
                return 'atributo';
            }
        }

        return preg_match('/<\/?[a-z][^>]*>/i', $antes) === 1 ? 'html' : 'desconocido';
    }

    public function fragmento(int $linea): string
    {
        $texto = trim($this->lineas[$linea - 1] ?? '');
        if (function_exists('mb_strlen') && function_exists('mb_substr')) {
            return mb_strlen($texto, 'UTF-8') > 180
                ? mb_substr($texto, 0, 177, 'UTF-8') . '...'
                : $texto;
        }

        // mbstring es opcional: conserva el límite en caracteres sin romper UTF-8.
        if (preg_match_all('/./us', $texto, $caracteres) !== false) {
            return count($caracteres[0]) > 180
                ? implode('', array_slice($caracteres[0], 0, 177)) . '...'
                : $texto;
        }

        // Último recurso para una línea que no contiene UTF-8 válido.
        return strlen($texto) > 180 ? substr($texto, 0, 177) . '...' : $texto;
    }

    public function reportar(
        ReglaCodigo $regla,
        Severidad $severidad,
        Node|int $ubicacion,
        string $descripcion,
        string $recomendacion,
        Certeza $certeza = Certeza::POTENCIAL,
        TipoHallazgo $tipo = TipoHallazgo::VULNERABILIDAD,
        ?Node $identidad = null,
    ): void {
        $linea = is_int($ubicacion) ? $ubicacion : $ubicacion->getStartLine();
        $nodoIdentidad = $identidad ?? ($ubicacion instanceof Node ? $ubicacion : null);
        $impresora = new \PhpParser\PrettyPrinter\Standard();
        $codigoIdentidad = $nodoIdentidad instanceof Expr
            ? $impresora->prettyPrintExpr($nodoIdentidad)
            : ($nodoIdentidad === null ? '' : $impresora->prettyPrint([$nodoIdentidad]));
        $huella = $nodoIdentidad === null ? '' : get_class($nodoIdentidad) . '|' . $codigoIdentidad;
        $huella = preg_replace('/\s+/', ' ', trim($huella)) ?? trim($huella);
        $this->hallazgos[] = new Hallazgo(
            $regla->id(),
            $regla->titulo(),
            $severidad,
            $this->fichero,
            $linea,
            $descripcion,
            $recomendacion,
            $this->fragmento($linea),
            $certeza,
            $tipo,
            '',
            '',
            $huella,
        );
    }

    /** @return list<Hallazgo> */
    public function hallazgos(): array
    {
        return $this->hallazgos;
    }
}
