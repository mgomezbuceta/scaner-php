<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class AsignacionMasiva extends ReglaBase
{
    private const METODOS_LARAVEL = ['create', 'fill', 'update', 'firstorcreate', 'firstornew', 'updateorcreate', 'make', 'newinstance'];
    private const METODOS_LARAVEL_FORZADOS = ['forcefill', 'forcecreate', 'forcecreatequietly'];
    private const METODOS_CAKE = ['newentity' => [0, 1], 'newentities' => [0, 1], 'patchentity' => [1, 2], 'patchentities' => [1, 2]];

    public function id(): string
    {
        return 'ASIGNACION_MASIVA';
    }

    public function titulo(): string
    {
        return 'Asignación masiva (mass assignment)';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        if ($nodo instanceof Stmt\Property) {
            $this->revisarPropiedad($nodo, $ctx);
            return;
        }
        $metodo = $this->metodo($nodo);
        if ($metodo === null) {
            return;
        }

        // Laravel: Model::unguard() desactiva la protección globalmente.
        if (in_array($metodo, ['unguard', 'unguarded'], true) && $nodo instanceof Expr\StaticCall) {
            $ctx->reportar($this, Severidad::ALTA, $nodo,
                'Se desactiva la protección de asignación masiva de Eloquent (unguard).',
                'Elimina unguard() del código de aplicación; define $fillable en cada modelo.');
            return;
        }

        if ($ctx->proyecto->esLaravel()) {
            $forzado = in_array($metodo, self::METODOS_LARAVEL_FORZADOS, true);
            if (!$forzado && !in_array($metodo, self::METODOS_LARAVEL, true)) {
                return;
            }
            foreach ($this->args($nodo) as $arg) {
                if ($this->esPeticionCompleta($ctx, $arg)) {
                    $ctx->reportar($this, $forzado ? Severidad::ALTA : Severidad::MEDIA, $nodo,
                        $forzado
                            ? "->{$metodo}() recibe la petición completa e ignora \$fillable/\$guarded."
                            : "->{$metodo}() recibe la petición completa; la seguridad depende solo de \$fillable/\$guarded del modelo.",
                        'Pasa solo los campos validados: $request->validated() o $request->only([...]).');
                    return;
                }
            }
            return;
        }

        if ($ctx->proyecto->esCake() && isset(self::METODOS_CAKE[$metodo])) {
            [$iDatos, $iOpciones] = self::METODOS_CAKE[$metodo];
            $datos = $this->arg($nodo, $iDatos);
            if ($datos === null || !$this->esPeticionCompleta($ctx, $datos)) {
                return;
            }
            $opciones = $this->arg($nodo, $iOpciones);
            if ($opciones instanceof Expr\Array_ && $this->tieneListaCamposFija($opciones)) {
                return;
            }
            $ctx->reportar($this, Severidad::BAJA, $nodo,
                "->{$metodo}() recibe todos los datos de la petición sin 'fields'; la protección depende de \$_accessible de la entidad.",
                "Limita los campos con ['fields' => [...]] o asegúrate de que \$_accessible no marca campos sensibles (rol, is_admin, password...).");
        }
    }

    private function revisarPropiedad(Stmt\Property $propiedad, Contexto $ctx): void
    {
        foreach ($propiedad->props as $prop) {
            $nombre = $prop->name->toString();
            if ($nombre === 'guarded' && $prop->default instanceof Expr\Array_ && $prop->default->items === []) {
                $ctx->reportar($this, Severidad::ALTA, $propiedad,
                    'El modelo declara $guarded = []: todos sus atributos son asignables en masa.',
                    'Define $fillable con los campos permitidos o, al menos, protege los sensibles en $guarded.');
            }
            if ($nombre === '_accessible' && $prop->default instanceof Expr\Array_) {
                foreach ($prop->default->items as $item) {
                    if ($item?->key instanceof Node\Scalar\String_ && $item->key->value === '*'
                        && $item->value instanceof Expr\ConstFetch && strtolower($item->value->name->toString()) === 'true') {
                        $ctx->reportar($this, Severidad::ALTA, $propiedad,
                            "La entidad declara \$_accessible = ['*' => true]: cualquier campo es asignable desde la petición.",
                            "Pon '*' => false y habilita solo los campos editables.");
                    }
                }
            }
        }
    }

    /** $request->all(), $request->input(), $request->post(), $this->request->getData()... sin argumentos. */
    private function esPeticionCompleta(Contexto $ctx, Expr $expr): bool
    {
        if ($expr instanceof Expr\FuncCall && $this->funcion($expr) === 'request' && $expr->args === []) {
            return false;
        }
        if ($expr instanceof Expr\MethodCall && $ctx->clasificador->esObjetoRequest($expr->var)) {
            $metodo = $this->metodo($expr);
            $sinArgumentos = $expr->args === [];
            return ($metodo === 'all')
                || ($metodo === 'except')
                || ($sinArgumentos && in_array($metodo, ['input', 'post', 'json', 'getdata', 'getparsedbody', 'query', 'getquery'], true));
        }
        if ($expr instanceof Expr\MethodCall && $this->metodo($expr) === 'all' && $expr->var instanceof Expr\MethodCall
            && $this->metodo($expr->var) === 'json' && $ctx->clasificador->esObjetoRequest($expr->var->var)) {
            return true;
        }
        if ($expr instanceof Expr\StaticCall && $this->claseEstatica($expr) === 'request' && $this->metodo($expr) === 'all') {
            return true;
        }
        return $expr instanceof Expr\Variable && in_array($expr->name, ['_POST', '_GET', '_REQUEST'], true);
    }

    /**
     * Solo una lista literal de campos restringe de verdad la asignación.
     * accessibleFields modifica permisos de la entidad; no equivale a una allowlist.
     */
    private function tieneListaCamposFija(Expr\Array_ $opciones): bool
    {
        foreach ($opciones->items as $item) {
            if (!$item instanceof Node\ArrayItem || !$item->key instanceof Node\Scalar\String_
                || $item->key->value !== 'fields' || !$item->value instanceof Expr\Array_) {
                continue;
            }

            if ($item->value->items === []) {
                return false;
            }
            foreach ($item->value->items as $campo) {
                if (!$campo instanceof Node\ArrayItem || $campo->unpack
                    || !$campo->value instanceof Node\Scalar\String_ || $campo->value->value === '*') {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    /** @param list<string> $claves */
    private function tieneClave(Expr\Array_ $array, array $claves): bool
    {
        foreach ($array->items as $item) {
            if ($item?->key instanceof Node\Scalar\String_ && in_array($item->key->value, $claves, true)) {
                return true;
            }
        }
        return false;
    }
}
