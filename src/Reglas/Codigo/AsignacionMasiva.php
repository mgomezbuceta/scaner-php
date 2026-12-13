<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\TipoHallazgo;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class AsignacionMasiva extends ReglaBase
{
    private const METODOS_LARAVEL = ['create', 'fill', 'update', 'firstorcreate', 'firstornew', 'updateorcreate', 'make', 'newinstance'];
    private const METODOS_LARAVEL_FORZADOS = ['forcefill', 'forcecreate', 'forcecreatequietly'];
    /** Método => [índice datos, índice opciones, nombre datos, nombre opciones]. */
    private const METODOS_CAKE = [
        'newentity' => [0, 1, 'data', 'options'],
        'newentities' => [0, 1, 'data', 'options'],
        'patchentity' => [1, 2, 'data', 'options'],
        'patchentities' => [1, 2, 'data', 'options'],
    ];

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

            $claseModelo = $this->claseModelo($nodo, $ctx);
            if ($claseModelo !== null && $ctx->indiceMetodos !== null
                && $ctx->indiceMetodos->esModeloEloquent($claseModelo)) {
                $proteccion = $ctx->indiceMetodos->proteccionMassAssignment($claseModelo);
                if (!$forzado && $proteccion === null) {
                    // Eloquent protege por defecto con guarded=['*']; no inventamos una vulnerabilidad.
                    return;
                }
                if (!$forzado && $proteccion !== null) {
                    $severidad = $this->severidadProteccion($proteccion);
                    if ($severidad === null) {
                        return;
                    }
                    foreach ($this->args($nodo) as $arg) {
                        if ($this->esPeticionCompleta($ctx, $arg)) {
                            $certeza = $severidad === Severidad::ALTA ? Certeza::PROBABLE : Certeza::POTENCIAL;
                            $tipo = $severidad === Severidad::ALTA ? TipoHallazgo::VULNERABILIDAD : TipoHallazgo::RECOMENDACION;
                            $ctx->reportar($this, $severidad, $nodo,
                                $severidad === Severidad::BAJA
                                    ? "->{$metodo}() recibe la petición completa, pero el modelo declara una allowlist literal; revisa que no incluya atributos sensibles."
                                    : "->{$metodo}() recibe la petición completa y la protección del modelo no excluye atributos sensibles.",
                                'Pasa solo los campos validados y comprueba que $fillable/$guarded excluye atributos como role, is_admin, owner_id o balance.',
                                $certeza, $tipo);
                            return;
                        }
                    }
                    return;
                }
            } elseif ($claseModelo !== null && $ctx->indiceMetodos !== null) {
                // La clase está resuelta y no hereda de Eloquent: no es mass assignment de Laravel.
                return;
            }

            foreach ($this->args($nodo) as $arg) {
                if ($this->esPeticionCompleta($ctx, $arg)) {
                    $ctx->reportar(
                        $this,
                        $forzado ? Severidad::ALTA : Severidad::MEDIA,
                        $nodo,
                        $forzado
                            ? "->{$metodo}() recibe la petición completa e ignora \$fillable/\$guarded."
                            : "->{$metodo}() recibe la petición completa; no se ha podido resolver la protección efectiva del modelo.",
                        'Pasa solo los campos validados: $request->validated() o $request->only([...]); revisa la allowlist del modelo.',
                        $forzado ? Certeza::PROBABLE : Certeza::POTENCIAL,
                        $forzado ? TipoHallazgo::VULNERABILIDAD : TipoHallazgo::RIESGO_CONFIGURACION
                    );
                    return;
                }
            }
            return;
        }

        if ($ctx->proyecto->esCake() && $metodo === 'set'
            && ($nodo instanceof Expr\MethodCall || $nodo instanceof Expr\NullsafeMethodCall)) {
            $this->revisarSetCake($nodo, $ctx);
            return;
        }

        if ($ctx->proyecto->esCake() && isset(self::METODOS_CAKE[$metodo])) {
            [$iDatos, $iOpciones, $nombreDatos, $nombreOpciones] = self::METODOS_CAKE[$metodo];
            $datos = $this->argPorNombre($nodo, $nombreDatos, $iDatos);
            if ($datos === null || !$this->esPeticionCompleta($ctx, $datos)) {
                return;
            }
            $opciones = $this->argPorNombre($nodo, $nombreOpciones, $iOpciones);
            if ($opciones instanceof Expr\Array_ && $this->tieneListaCamposFija($opciones)) {
                return;
            }
            $ctx->reportar(
                $this,
                Severidad::MEDIA,
                $nodo,
                "->{$metodo}() recibe todos los datos de la petición sin 'fields'; no se ha podido confirmar qué campos permite \$_accessible.",
                "Limita los campos con ['fields' => [...]] y revisa \$_accessible en la entidad. La llamada aislada no demuestra que un atributo sensible sea asignable.",
                Certeza::POTENCIAL,
                TipoHallazgo::RIESGO_CONFIGURACION
            );
        }
    }

    /** Resuelve el modelo de llamadas estáticas, instancias directas y propiedades tipadas. */
    private function claseModelo(Node $nodo, Contexto $ctx): ?string
    {
        if ($nodo instanceof Expr\StaticCall && $nodo->class instanceof Node\Name) {
            $resuelto = $nodo->class->getAttribute('resolvedName');
            return $resuelto instanceof Node\Name ? $resuelto->toString() : $nodo->class->toString();
        }

        if (($nodo instanceof Expr\MethodCall || $nodo instanceof Expr\NullsafeMethodCall)
            && $nodo->var instanceof Expr\New_ && $nodo->var->class instanceof Node\Name) {
            $resuelto = $nodo->var->class->getAttribute('resolvedName');
            return $resuelto instanceof Node\Name ? $resuelto->toString() : $nodo->var->class->toString();
        }

        if (($nodo instanceof Expr\MethodCall || $nodo instanceof Expr\NullsafeMethodCall)
            && $nodo->var instanceof Expr\Variable && is_string($nodo->var->name)
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null && $ctx->metodoActual() !== null) {
            return $ctx->indiceMetodos->tipoVariable($ctx->claseActual(), $ctx->metodoActual(), $nodo->var->name);
        }

        if (($nodo instanceof Expr\MethodCall || $nodo instanceof Expr\NullsafeMethodCall)
            && $nodo->var instanceof Expr\PropertyFetch
            && $nodo->var->var instanceof Expr\Variable
            && $nodo->var->var->name === 'this'
            && $nodo->var->name instanceof Node\Identifier
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null) {
            return $ctx->indiceMetodos->tipoPropiedad($ctx->claseActual(), $nodo->var->name->toString());
        }

        return null;
    }

    /** @param array{fillableDeclarado?:bool,fillable:?list<string>,guardedDeclarado?:bool,guarded:?list<string>} $proteccion */
    private function severidadProteccion(array $proteccion): ?Severidad
    {
        $sensibles = [
            'admin', 'is_admin', 'role', 'roles', 'permission', 'permissions',
            'password', 'email_verified_at', 'verified', 'status', 'balance',
            'credits', 'owner_id', 'user_id', 'tenant_id', 'account_id',
            'price', 'amount', 'published', 'approved', 'active', 'is_active',
            'is_superuser', 'remember_token',
        ];

        if (($proteccion['fillableDeclarado'] ?? false)) {
            if ($proteccion['fillable'] === null) {
                return Severidad::MEDIA;
            }
            if ($proteccion['fillable'] === []) {
                return null;
            }
            return array_intersect($sensibles, $proteccion['fillable']) !== []
                ? Severidad::ALTA
                : Severidad::BAJA;
        }

        if (($proteccion['guardedDeclarado'] ?? false)) {
            if ($proteccion['guarded'] === null) {
                return Severidad::MEDIA;
            }
            if (in_array('*', $proteccion['guarded'], true)) {
                return null;
            }
            return array_diff($sensibles, $proteccion['guarded']) !== []
                ? Severidad::ALTA
                : Severidad::BAJA;
        }

        return null;
    }

    private function revisarPropiedad(Stmt\Property $propiedad, Contexto $ctx): void
    {
        foreach ($propiedad->props as $prop) {
            $nombre = $prop->name->toString();
            if ($nombre === 'guarded' && $prop->default instanceof Expr\Array_ && $prop->default->items === []) {
                $ctx->reportar($this, Severidad::MEDIA, $propiedad,
                    'El modelo declara $guarded = []: cualquier atributo puede asignarse mediante operaciones de asignación masiva. Por sí solo no confirma una ruta explotable; hay que revisar los datos que llegan a create()/fill()/update().',
                    'Define $fillable con los campos permitidos o protege los sensibles en $guarded; pasa solo datos validados.',
                    Certeza::POTENCIAL, TipoHallazgo::RIESGO_CONFIGURACION);
            }
            if ($nombre === '_accessible' && $prop->default instanceof Expr\Array_) {
                foreach ($prop->default->items as $item) {
                    if ($item?->key instanceof Node\Scalar\String_ && $item->key->value === '*'
                        && $item->value instanceof Expr\ConstFetch && strtolower($item->value->name->toString()) === 'true') {
                        $ctx->reportar($this, Severidad::MEDIA, $propiedad,
                            "La entidad declara \$_accessible = ['*' => true]: permite asignar cualquier campo. Es un riesgo de configuración, no una vulnerabilidad confirmada sin una llamada que mezcle datos no confiables.",
                            "Pon '*' => false y habilita solo los campos editables; revisa los usos de newEntity()/patchEntity() que reciben datos de la petición.",
                            Certeza::POTENCIAL, TipoHallazgo::RIESGO_CONFIGURACION);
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
                || ($sinArgumentos && in_array($metodo, ['input', 'post', 'json', 'getdata', 'getparsedbody', 'query', 'getquery', 'validated'], true));
        }
        if ($expr instanceof Expr\MethodCall && $expr->var instanceof Expr\MethodCall
            && $this->metodo($expr->var) === 'safe'
            && $ctx->clasificador->esObjetoRequest($expr->var->var)
            && in_array($this->metodo($expr), ['all', 'only', 'except'], true)) {
            return true;
        }
        if ($expr instanceof Expr\MethodCall && $this->metodo($expr) === 'all' && $expr->var instanceof Expr\MethodCall
            && $this->metodo($expr->var) === 'json' && $ctx->clasificador->esObjetoRequest($expr->var->var)) {
            return true;
        }
        if ($expr instanceof Expr\StaticCall && $this->claseEstatica($expr) === 'request' && $this->metodo($expr) === 'all') {
            return true;
        }
        if ($expr instanceof Expr\Variable && in_array($expr->name, ['_POST', '_GET', '_REQUEST'], true)) {
            return true;
        }
        // Conserva la contaminación de las claves cuando getData()/getQuery() se asignan a una variable local.
        return $ctx->proyecto->esCake() && $expr instanceof Expr\Variable
            && $ctx->clasificador->nivelClaves($expr) === Nivel::CONTAMINADO;
    }

    private function revisarSetCake(Expr\MethodCall|Expr\NullsafeMethodCall $nodo, Contexto $ctx): void
    {
        $datos = $this->argPorNombre($nodo, 'field', 0);
        if ($datos === null) {
            return;
        }
        $opciones = $this->argPorNombre($nodo, 'options', 2);
        if (!$this->tieneGuardFalse($opciones)) {
            $opciones = $this->argPorNombre($nodo, 'options', 1);
        }
        if (!$this->tieneGuardFalse($opciones)) {
            return;
        }

        $nivel = $ctx->clasificador->nivel($datos);
        if ($datos instanceof Expr\Variable && $ctx->clasificador->nivelClaves($datos) === Nivel::CONTAMINADO) {
            $nivel = Nivel::CONTAMINADO;
        }
        if ($nivel === Nivel::SEGURO) {
            return;
        }
        $ctx->reportar($this, $nivel === Nivel::CONTAMINADO ? Severidad::ALTA : Severidad::MEDIA, $nodo,
            'Entity::set() usa guard=false y permite asignar campos sin la protección de $_accessible.',
            'No desactives guard en datos de petición; construye una allowlist de campos y valida los valores antes de asignarlos.');
    }

    private function tieneGuardFalse(?Expr $opciones): bool
    {
        if (!$opciones instanceof Expr\Array_) {
            return false;
        }
        foreach ($opciones->items as $item) {
            if ($item?->key instanceof Node\Scalar\String_ && $item->key->value === 'guard'
                && $item->value instanceof Expr\ConstFetch
                && strtolower($item->value->name->toString()) === 'false') {
                return true;
            }
        }
        return false;
    }

    /**
     * Solo una lista literal de campos restringe de verdad la asignación.
     * accessibleFields modifica permisos de la entidad; no equivale a una allowlist.
     */
    private function tieneListaCamposFija(Expr\Array_ $opciones): bool
    {
        $tieneFields = false;
        $tieneAssociated = false;
        $camposSensibles = [
            'admin', 'is_admin', 'role', 'role_id', 'roles',
            'permission', 'permissions', 'owner_id', 'user_id',
            'tenant_id', 'account_id', 'status', 'active',
            'is_active', 'verified', 'email_verified_at',
            'approved', 'published', 'balance', 'credits',
            'price', 'amount',
        ];

        foreach ($opciones->items as $item) {
            if (!$item instanceof Node\ArrayItem || !$item->key instanceof Node\Scalar\String_) {
                continue;
            }

            if ($item->key->value === 'associated') {
                $tieneAssociated = true;
                continue;
            }
            if ($item->key->value !== 'fields' || !$item->value instanceof Expr\Array_) {
                continue;
            }

            $tieneFields = true;
            if ($item->value->items === []) {
                return false;
            }
            foreach ($item->value->items as $campo) {
                if (!$campo instanceof Node\ArrayItem || $campo->unpack
                    || !$campo->value instanceof Node\Scalar\String_ || $campo->value->value === '*') {
                    return false;
                }
                // Una allowlist literal no protege atributos sensibles.
                if (in_array(strtolower($campo->value->value), $camposSensibles, true)) {
                    return false;
                }
            }
        }

        // fields de la entidad principal no restringe el marshalling asociado.
        return $tieneFields && !$tieneAssociated;
    }
}
