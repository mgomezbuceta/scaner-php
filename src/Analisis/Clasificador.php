<?php
declare(strict_types=1);

namespace ScanerPhp\Analisis;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;

/**
 * Análisis de contaminación (taint) ligero con resúmenes interprocedimentales conservadores: determina si una expresión
 * contiene entrada del usuario, se construye dinámicamente o es literal.
 */
final class Clasificador
{
    public const SUPERGLOBALES = ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER'];

    /** Métodos de un objeto Request (Laravel / CakePHP / PSR-7) que devuelven entrada del usuario. */
    private const METODOS_ENTRADA = [
        // Laravel
        'input', 'get', 'query', 'post', 'all', 'only', 'except', 'json', 'cookie', 'header',
        'file', 'allfiles', 'route', 'string', 'str', 'collect', 'validated', 'safe', 'getcontent',
        'server', 'fullurl', 'path', 'segment', 'segments', 'keys', 'getclientoriginalname', 'getclientoriginalextension', 'ip', 'method', 'getmethod',
        // CakePHP / PSR-7
        'getdata', 'getquery', 'getparam', 'getqueryparams', 'getparsedbody', 'getcookie',
        'getcookieparams', 'getuploadedfile', 'getuploadedfiles', 'getheaderline', 'getheader',
        'getbody', 'getattribute', 'getrequesttarget', 'getenv',
    ];

    /** Métodos del Request que devuelven valores tipados y, por tanto, seguros. */
    private const METODOS_REQUEST_SEGUROS = [
        'integer', 'boolean', 'float', 'date', 'enum', 'has', 'filled', 'missing', 'isjson',
        'ismethod', 'is', 'ajax', 'expectsjson', 'wantsjson', 'hasfile', 'exists',
        'routeis', 'acceptsjson',
    ];

    /** Métodos que devuelven fechas o números formateados. */
    private const METODOS_FORMATO = ['format', 'i18nformat', 'nice', 'timeagoinwords', 'todatestring', 'todatetimestring', 'totimestring', 'toiso8601string', 'diffforhumans', 'count', 'gettimestamp', 'year', 'month', 'day'];

    /** Nombres habituales de variables que guardan un helper de vista. */
    private const ALIAS_HELPERS = ['form', 'html', 'paginator', 'url', 'number', 'time', 'text', 'flash', 'breadcrumbs', 'helper'];

    /** Parámetros/atributos que resuelve el router o el framework, no el usuario. */
    private const PARAMETROS_ROUTER = ['controller', 'action', 'prefix', 'plugin', 'webroot', 'base', 'csrftoken', '_matchedroute', '_ext', '_name', 'here', 'route', 'identity', 'authentication', 'session', 'flash', 'cspscriptnonce', 'cspstylenonce'];

    /** Funciones que neutralizan cualquier contaminación (devuelven números, booleanos o hashes). */
    private const SANEADORES_GENERALES = [
        'intval', 'floatval', 'boolval', 'abs', 'round', 'floor', 'ceil', 'count', 'sizeof',
        'strlen', 'mb_strlen', 'is_numeric', 'is_int', 'is_string', 'is_array', 'is_null',
        'in_array', 'array_key_exists', 'isset', 'empty', 'md5', 'sha1', 'crc32',
        'password_verify', 'ctype_digit', 'ctype_alnum', 'time',
    ];

    /** Funciones de la entrada del usuario (helpers globales). */
    private const FUNCIONES_ENTRADA = ['request', 'old', 'filter_input', 'getallheaders', 'file_get_contents_php_input'];

    /** Clases fachada cuyos métodos estáticos devuelven entrada del usuario. */
    private const FACHADAS_ENTRADA = ['request', 'input'];

    private ?IndiceMetodos $indiceMetodos;
    private ?string $claseActual = null;

    public function __construct(private readonly Alcances $alcances, ?IndiceMetodos $indiceMetodos = null)
    {
        $this->indiceMetodos = $indiceMetodos;
    }

    public function establecerClaseActual(?string $clase): void
    {
        $this->claseActual = $clase;
    }

    private function nivelResumenMetodo(string $clase, string $metodo, array $argumentos, array $saneadores, bool $metodosThisSeguros): ?Nivel
    {
        $resumen = $this->indiceMetodos?->obtener($clase, $metodo);
        if ($resumen === null) {
            return null;
        }
        if ($resumen['fuente']) {
            return Nivel::CONTAMINADO;
        }
        $niveles = [];
        foreach ($resumen['parametros'] as $indice) {
            if (isset($argumentos[$indice])) {
                $niveles[] = $this->nivel($argumentos[$indice]->value, $saneadores, $metodosThisSeguros);
            }
        }
        return $niveles === [] ? Nivel::DESCONOCIDO : Nivel::max(...$niveles);
    }

    /**
     * @param list<string> $saneadores funciones adicionales que sanean para el contexto de la regla
     */
    public function nivel(?Node $nodo, array $saneadores = [], bool $metodosThisSeguros = false): Nivel
    {
        if ($nodo === null) {
            return Nivel::SEGURO;
        }
        if ($nodo instanceof Node\Arg) {
            return $this->nivel($nodo->value, $saneadores, $metodosThisSeguros);
        }
        $r = fn (?Node $n) => $this->nivel($n, $saneadores, $metodosThisSeguros);

        switch (true) {
            case $nodo instanceof Scalar\String_:
            case $nodo instanceof Scalar\Int_:
            case $nodo instanceof Scalar\Float_:
            case $nodo instanceof Scalar\MagicConst:
            case $nodo instanceof Scalar\InterpolatedStringPart:
            case $nodo instanceof Node\InterpolatedStringPart:
            case $nodo instanceof Expr\ConstFetch:
            case $nodo instanceof Expr\ClassConstFetch:
            case $nodo instanceof Expr\Cast\Int_:
            case $nodo instanceof Expr\Cast\Double:
            case $nodo instanceof Expr\Cast\Bool_:
            case $nodo instanceof Expr\Isset_:
            case $nodo instanceof Expr\Empty_:
            case $nodo instanceof Expr\Instanceof_:
            case $nodo instanceof Expr\BooleanNot:
            case $nodo instanceof Expr\Closure:
            case $nodo instanceof Expr\ArrowFunction:
                return Nivel::SEGURO;

            case $nodo instanceof Scalar\InterpolatedString:
                $max = Nivel::max(...array_map($r, $nodo->parts));
                return $max === Nivel::SEGURO ? Nivel::SEGURO : Nivel::max($max, Nivel::DINAMICO);

            case $nodo instanceof Expr\BinaryOp\Concat:
                $max = Nivel::max($r($nodo->left), $r($nodo->right));
                return $max === Nivel::SEGURO ? Nivel::SEGURO : Nivel::max($max, Nivel::DINAMICO);

            case $nodo instanceof Expr\BinaryOp\Coalesce:
                return Nivel::max($r($nodo->left), $r($nodo->right));

            // Comparaciones y operaciones aritméticas fuerzan resultados escalares.
            case $nodo instanceof Expr\BinaryOp\BooleanAnd:
            case $nodo instanceof Expr\BinaryOp\BooleanOr:
            case $nodo instanceof Expr\BinaryOp\LogicalAnd:
            case $nodo instanceof Expr\BinaryOp\LogicalOr:
            case $nodo instanceof Expr\BinaryOp\LogicalXor:
            case $nodo instanceof Expr\BinaryOp\Equal:
            case $nodo instanceof Expr\BinaryOp\Identical:
            case $nodo instanceof Expr\BinaryOp\NotEqual:
            case $nodo instanceof Expr\BinaryOp\NotIdentical:
            case $nodo instanceof Expr\BinaryOp\Smaller:
            case $nodo instanceof Expr\BinaryOp\SmallerOrEqual:
            case $nodo instanceof Expr\BinaryOp\Greater:
            case $nodo instanceof Expr\BinaryOp\GreaterOrEqual:
            case $nodo instanceof Expr\BinaryOp\Spaceship:
            case $nodo instanceof Expr\BinaryOp\Plus:
            case $nodo instanceof Expr\BinaryOp\Minus:
            case $nodo instanceof Expr\BinaryOp\Mul:
            case $nodo instanceof Expr\BinaryOp\Div:
            case $nodo instanceof Expr\BinaryOp\Mod:
            case $nodo instanceof Expr\BinaryOp\Pow:
            case $nodo instanceof Expr\BinaryOp\ShiftLeft:
            case $nodo instanceof Expr\BinaryOp\ShiftRight:
            case $nodo instanceof Expr\UnaryMinus:
            case $nodo instanceof Expr\UnaryPlus:
                return Nivel::SEGURO;

            // Las operaciones bit a bit entre strings pueden conservar caracteres arbitrarios.
            case $nodo instanceof Expr\BinaryOp\BitwiseAnd:
            case $nodo instanceof Expr\BinaryOp\BitwiseOr:
            case $nodo instanceof Expr\BinaryOp\BitwiseXor:
            case $nodo instanceof Expr\BinaryOp:
                return Nivel::max($r($nodo->left), $r($nodo->right));

            case $nodo instanceof Expr\BitwiseNot:
                return $r($nodo->expr);

            case $nodo instanceof Expr\Ternary:
                return Nivel::max($r($nodo->if ?? $nodo->cond), $r($nodo->else));

            case $nodo instanceof Expr\Match_:
                $niveles = [];
                foreach ($nodo->arms as $brazo) {
                    $niveles[] = $r($brazo->body);
                }
                return Nivel::max(...$niveles);

            case $nodo instanceof Expr\Cast\String_:
            case $nodo instanceof Expr\Cast\Array_:
                return $r($nodo->expr);

            case $nodo instanceof Expr\Array_:
                $niveles = [Nivel::SEGURO];
                foreach ($nodo->items as $item) {
                    if ($item !== null) {
                        $niveles[] = $r($item->value);
                        $niveles[] = $r($item->key);
                    }
                }
                return Nivel::max(...$niveles);

            case $nodo instanceof Expr\Variable:
                return $this->nivelVariable($nodo);

            case $nodo instanceof Expr\ArrayDimFetch:
                if (($claveArray = $this->claveArrayReferencia($nodo)) !== null) {
                    $nivelArray = $this->alcances->nivelPropiedad($claveArray);
                    if ($nivelArray !== null) {
                        return $nivelArray;
                    }
                }
                return $r($nodo->var);

            case $nodo instanceof Expr\PropertyFetch:
            case $nodo instanceof Expr\NullsafePropertyFetch:
                if (!$nodo->name instanceof Node\Identifier) {
                    return Nivel::DESCONOCIDO;
                }
                if ($this->esThis($nodo->var)) {
                    if ($this->claseActual !== null) {
                        $clave = strtolower($this->claseActual . '::$this->' . $nodo->name->toString());
                        return $this->alcances->nivelPropiedad($clave) ?? Nivel::DESCONOCIDO;
                    }
                    return Nivel::DESCONOCIDO;
                }
                if ($nodo->var instanceof Expr\Variable && is_string($nodo->var->name)) {
                    $identidad = $this->alcances->identidadObjeto($nodo->var->name);
                    if ($identidad !== null) {
                        $clave = strtolower($identidad . '::$objeto->' . $nodo->name->toString());
                        return $this->alcances->nivelPropiedad($clave) ?? Nivel::DESCONOCIDO;
                    }
                }
                return Nivel::DESCONOCIDO;

            case $nodo instanceof Expr\MethodCall:
            case $nodo instanceof Expr\NullsafeMethodCall:
                return $this->nivelLlamadaMetodo($nodo, $saneadores, $metodosThisSeguros);

            case $nodo instanceof Expr\StaticCall:
                $clase = $nodo->class instanceof Node\Name ? strtolower($nodo->class->getLast()) : '';
                $claseResuelta = $nodo->class instanceof Node\Name
                    ? $nodo->class->getAttribute('resolvedName')
                    : null;
                $claseIndice = $claseResuelta instanceof Node\Name
                    ? $claseResuelta->toString()
                    : (in_array($clase, ['self', 'static'], true) ? ($this->claseActual ?? '') : $clase);
                $metodo = $nodo->name instanceof Node\Identifier ? $nodo->name->toLowerString() : '';
                if (in_array($clase, self::FACHADAS_ENTRADA, true) && in_array($metodo, self::METODOS_ENTRADA, true)) {
                    return Nivel::CONTAMINADO;
                }
                if ($clase === 'db' && $metodo === 'raw') {
                    return $r($nodo->args[0] ?? null);
                }
                if ($clase !== '' && $metodo !== '') {
                    $resumen = $this->nivelResumenMetodo($claseIndice, $metodo, $nodo->args, $saneadores, $metodosThisSeguros);
                    if ($resumen !== null) {
                        return $resumen;
                    }
                }
                return Nivel::DESCONOCIDO;

            case $nodo instanceof Expr\FuncCall:
                return $this->nivelLlamadaFuncion($nodo, $saneadores, $metodosThisSeguros);

            case $nodo instanceof Expr\Assign:
                return $r($nodo->expr);

            case $nodo instanceof Expr\ErrorSuppress:
                return $r($nodo->expr);
        }
        return Nivel::DESCONOCIDO;
    }

    /**
     * Nivel de contaminación de las CLAVES de un array (relevante en CakePHP, donde las claves
     * de las condiciones se insertan en el SQL).
     */
    public function nivelClaves(?Node $nodo): Nivel
    {
        if ($nodo === null) {
            return Nivel::SEGURO;
        }
        if ($nodo instanceof Node\Arg) {
            return $this->nivelClaves($nodo->value);
        }
        if ($nodo instanceof Expr\Array_) {
            $niveles = [Nivel::SEGURO];
            foreach ($nodo->items as $item) {
                if ($item === null) {
                    continue;
                }
                if ($item->unpack) {
                    $niveles[] = $this->nivelClaves($item->value);
                }
                if ($item->key !== null) {
                    $niveles[] = $this->nivel($item->key);
                }
                if ($item->value instanceof Expr\Array_) {
                    $niveles[] = $this->nivelClaves($item->value);
                }
            }
            return Nivel::max(...$niveles);
        }
        if ($nodo instanceof Expr\Variable && is_string($nodo->name)) {
            if (in_array($nodo->name, self::SUPERGLOBALES, true)) {
                return Nivel::CONTAMINADO;
            }
            return $this->alcances->nivelClavesDe($nodo->name) ?? Nivel::DESCONOCIDO;
        }
        if ($nodo instanceof Expr\Ternary) {
            return Nivel::max($this->nivelClaves($nodo->if ?? $nodo->cond), $this->nivelClaves($nodo->else));
        }
        if ($nodo instanceof Expr\BinaryOp\Coalesce) {
            return Nivel::max($this->nivelClaves($nodo->left), $this->nivelClaves($nodo->right));
        }
        if ($nodo instanceof Expr\FuncCall && $nodo->name instanceof Node\Name
            && in_array(strtolower($nodo->name->getLast()), ['array_merge', 'array_replace', 'array_filter', 'compact'], true)) {
            $niveles = [Nivel::SEGURO];
            foreach ($nodo->args as $arg) {
                if ($arg instanceof Node\Arg) {
                    $niveles[] = $this->nivelClaves($arg->value);
                }
            }
            return Nivel::max(...$niveles);
        }
        // Arrays obtenidos directamente de la petición (getQuery(), all()...): claves controladas por el usuario.
        $nivel = $this->nivel($nodo);
        return $nivel === Nivel::CONTAMINADO ? Nivel::CONTAMINADO : Nivel::DESCONOCIDO;
    }

    public function esEntradaUsuario(?Node $nodo): bool
    {
        return $this->nivel($nodo) === Nivel::CONTAMINADO;
    }

    private function nivelVariable(Expr\Variable $variable): Nivel
    {
        if (!is_string($variable->name)) {
            return Nivel::DESCONOCIDO;
        }
        if (in_array($variable->name, self::SUPERGLOBALES, true)) {
            return Nivel::CONTAMINADO;
        }
        if ($variable->name === 'this') {
            return Nivel::DESCONOCIDO;
        }
        return $this->alcances->nivelDe($variable->name) ?? Nivel::DESCONOCIDO;
    }

    /** @param list<string> $saneadores */
    private function nivelLlamadaMetodo(Expr\MethodCall|Expr\NullsafeMethodCall $llamada, array $saneadores, bool $metodosThisSeguros): Nivel
    {
        $metodo = $llamada->name instanceof Node\Identifier ? $llamada->name->toLowerString() : '';
        if ($this->esThis($llamada->var) && $this->claseActual !== null && $metodo !== '') {
            $resumen = $this->nivelResumenMetodo($this->claseActual, $metodo, $llamada->args, $saneadores, $metodosThisSeguros);
            if ($resumen !== null) {
                return $resumen;
            }
        }
        // Symfony/Laravel UploadedFile expone nombre y extensión originales, ambos controlados por el cliente.
        if (in_array($metodo, ['getclientoriginalname', 'getclientoriginalextension'], true)) {
            return Nivel::CONTAMINADO;
        }
        if ($this->esObjetoRequest($llamada->var)) {
            if (in_array($metodo, ['getparam', 'getattribute', 'param'], true) && $this->argumentoLiteralEn($llamada, self::PARAMETROS_ROUTER)) {
                return Nivel::SEGURO;
            }
            if (in_array($metodo, self::METODOS_REQUEST_SEGUROS, true)) {
                return Nivel::SEGURO;
            }
            if (in_array($metodo, self::METODOS_ENTRADA, true)) {
                return Nivel::CONTAMINADO;
            }
            return Nivel::DESCONOCIDO;
        }
        if ($llamada->var instanceof Expr\PropertyFetch
            && $this->esThis($llamada->var->var)
            && $llamada->var->name instanceof Node\Identifier
            && $this->claseActual !== null
            && $this->indiceMetodos !== null) {
            $tipo = $this->indiceMetodos->tipoPropiedad($this->claseActual, $llamada->var->name->toString());
            if ($tipo !== null) {
                $resumen = $this->nivelResumenMetodo($tipo, $metodo, $llamada->args, $saneadores, $metodosThisSeguros);
                if ($resumen !== null) {
                    return $resumen;
                }
            }
        }
        if ($metodo !== '' && $this->indiceMetodos !== null) {
            $resumen = $this->indiceMetodos->obtenerUnicoPorMetodo($metodo);
            if ($resumen !== null) {
                if ($resumen['fuente']) {
                    return Nivel::CONTAMINADO;
                }
                $niveles = [];
                foreach ($resumen['parametros'] as $indice) {
                    if (isset($llamada->args[$indice])) {
                        $niveles[] = $this->nivel($llamada->args[$indice]->value, $saneadores, $metodosThisSeguros);
                    }
                }
                if ($niveles !== []) {
                    return Nivel::max(...$niveles);
                }
            }
        }
        // En plantillas, los helpers $this->Html->..., $this->Form->..., $this->fetch()... escapan por defecto,
        // igual que sus alias habituales ($form = $this->Form) y los métodos que formatean fechas/números.
        if ($metodosThisSeguros && ($this->cuelgaDeThis($llamada->var) || $this->esAliasHelper($llamada->var) || in_array($metodo, self::METODOS_FORMATO, true))) {
            return Nivel::SEGURO;
        }
        if (in_array($metodo, $saneadores, true)) {
            return Nivel::SEGURO;
        }
        $base = $this->nivel($llamada->var, $saneadores, $metodosThisSeguros);
        return $base === Nivel::CONTAMINADO ? Nivel::CONTAMINADO : Nivel::DESCONOCIDO;
    }

    /** @param list<string> $saneadores */
    private function nivelLlamadaFuncion(Expr\FuncCall $llamada, array $saneadores, bool $metodosThisSeguros): Nivel
    {
        if (!$llamada->name instanceof Node\Name) {
            return Nivel::DESCONOCIDO;
        }
        $funcion = strtolower($llamada->name->getLast());
        // Debe evaluarse antes del resumen interprocedimental: hash() es una función nativa
        // y su tercer argumento determina si devuelve bytes binarios o texto hexadecimal.
        if ($funcion === 'hash') {
            if ($this->hashDevuelveHexadecimal($llamada)) {
                return Nivel::SEGURO;
            }
            $niveles = [];
            foreach ($llamada->args as $arg) {
                if ($arg instanceof Node\Arg) {
                    $niveles[] = $this->nivel($arg->value, $saneadores, $metodosThisSeguros);
                }
            }
            return $niveles === [] ? Nivel::DESCONOCIDO : Nivel::max(...$niveles);
        }

        $indice = $this->indiceMetodos;
        if ($indice !== null) {
            $resuelto = $llamada->name->getAttribute('resolvedName');
            if ($resuelto instanceof Node\Name) {
                $nombreFuncion = $resuelto->toString();
            } else {
                $candidatoNamespace = $llamada->name->getAttribute('namespacedName');
                $nombreFuncion = $candidatoNamespace instanceof Node\Name
                    ? $candidatoNamespace->toString()
                    : $llamada->name->toString();
                if ($candidatoNamespace instanceof Node\Name
                    && !$indice->funcionIndexada($nombreFuncion)) {
                    $nombreFuncion = $llamada->name->toString();
                }
            }

            if ($indice->funcionIndexada($nombreFuncion)) {
                $resumen = $indice->obtenerFuncion($nombreFuncion);
                if ($resumen === null) {
                    return Nivel::DESCONOCIDO;
                }
                if ($resumen['fuente']) {
                    return Nivel::CONTAMINADO;
                }
                $niveles = [];
                foreach ($resumen['parametros'] as $indiceParametro) {
                    if (isset($llamada->args[$indiceParametro])) {
                        $niveles[] = $this->nivel($llamada->args[$indiceParametro]->value, $saneadores, $metodosThisSeguros);
                    }
                }
                return $niveles === [] ? Nivel::DESCONOCIDO : Nivel::max(...$niveles);
            }
        }

        if (in_array($funcion, self::FUNCIONES_ENTRADA, true)) {
            // request() sin argumentos devuelve el objeto; con argumento devuelve el valor.
            return ($funcion === 'request' && $llamada->args === []) ? Nivel::DESCONOCIDO : Nivel::CONTAMINADO;
        }
        if ($funcion === 'filter_var' && isset($llamada->args[1]) && $this->esFiltroValidacionNumerica($llamada->args[1])) {
            return Nivel::SEGURO;
        }
        // hash() solo devuelve un digest hexadecimal seguro cuando binary=false (valor por defecto).
        // Con binary=true el resultado contiene bytes arbitrarios y conserva la contaminación.
        if ($funcion === 'hash' && $this->hashDevuelveHexadecimal($llamada)) {
            return Nivel::SEGURO;
        }
        // Sin ENT_QUOTES no se puede asumir seguridad en atributos HTML entre comillas simples.
        if (in_array($funcion, ['htmlspecialchars', 'htmlentities'], true) && $this->usaEntQuotes($llamada)) {
            return Nivel::SEGURO;
        }
        if (in_array($funcion, self::SANEADORES_GENERALES, true) || in_array($funcion, $saneadores, true)) {
            return Nivel::SEGURO;
        }
        if ($llamada->args === []) {
            return Nivel::DESCONOCIDO;
        }
        // Propagación: la mayoría de funciones de cadena (trim, sprintf, implode...) conservan el contenido.
        $niveles = [];
        foreach ($llamada->args as $arg) {
            if ($arg instanceof Node\Arg) {
                $niveles[] = $this->nivel($arg->value, $saneadores, $metodosThisSeguros);
            }
        }
        return Nivel::max(...$niveles);
    }

    /** @param list<string> $permitidos */
    private function argumentoLiteralEn(Expr\MethodCall|Expr\NullsafeMethodCall $llamada, array $permitidos): bool
    {
        $arg = $llamada->args[0] ?? null;
        return $arg instanceof Node\Arg && $arg->value instanceof Scalar\String_
            && in_array(strtolower($arg->value->value), $permitidos, true);
    }

    private function hashDevuelveHexadecimal(Expr\FuncCall $llamada): bool
    {
        foreach ($llamada->args as $indice => $arg) {
            if (!$arg instanceof Node\Arg) {
                continue;
            }
            $esBinary = $arg->name instanceof Node\Identifier
                ? $arg->name->toLowerString() === 'binary'
                : $indice === 2;
            if (!$esBinary) {
                continue;
            }
            return $arg->value instanceof Expr\ConstFetch
                && strtolower($arg->value->name->toString()) === 'false';
        }
        return true;
    }

    private function usaEntQuotes(Expr\FuncCall $llamada): bool
    {
        foreach ($llamada->args as $indice => $arg) {
            if (!$arg instanceof Node\Arg) {
                continue;
            }
            $esFlags = $arg->name instanceof Node\Identifier
                ? $arg->name->toLowerString() === 'flags'
                : $indice === 1;
            if ($esFlags) {
                return $this->contieneEntQuotes($arg->value);
            }
        }

        // Desde PHP 8.1 el valor predeterminado es ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML401.
        return true;
    }

    private function contieneEntQuotes(Node $nodo): bool
    {
        if ($nodo instanceof Expr\ConstFetch) {
            return strtoupper($nodo->name->getLast()) === 'ENT_QUOTES';
        }
        if ($nodo instanceof Expr\BinaryOp\BitwiseOr) {
            return $this->contieneEntQuotes($nodo->left) || $this->contieneEntQuotes($nodo->right);
        }
        return false;
    }

    private function esFiltroValidacionNumerica(Node $arg): bool
    {
        $valor = $arg instanceof Node\Arg ? $arg->value : $arg;
        return $valor instanceof Expr\ConstFetch
            && in_array($valor->name->toString(), ['FILTER_VALIDATE_INT', 'FILTER_VALIDATE_FLOAT', 'FILTER_VALIDATE_BOOLEAN', 'FILTER_VALIDATE_BOOL'], true);
    }

    /** Ubicación estable para una dimensión de array con clave literal. */
    private function claveArrayReferencia(Expr\ArrayDimFetch $nodo): ?string
    {
        $dimensiones = [];
        $base = $nodo;
        while ($base instanceof Expr\ArrayDimFetch) {
            if ($base->dim instanceof Scalar\String_) {
                $dimensiones[] = ['s', $base->dim->value];
            } elseif ($base->dim instanceof Scalar\Int_) {
                $dimensiones[] = ['i', $base->dim->value];
            } else {
                return null;
            }
            $base = $base->var;
        }
        if (!$base instanceof Expr\Variable || !is_string($base->name)) {
            return null;
        }
        return '@array:' . $base->name . ':' . json_encode(array_reverse($dimensiones), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    public function esObjetoRequest(Node $nodo): bool
    {
        // $request, $req
        if ($nodo instanceof Expr\Variable && is_string($nodo->name)) {
            return in_array(strtolower($nodo->name), ['request', 'req', 'serverrequest'], true);
        }
        // $this->request
        if ($nodo instanceof Expr\PropertyFetch && $this->esThis($nodo->var) && $nodo->name instanceof Node\Identifier) {
            return $nodo->name->toLowerString() === 'request';
        }
        // request()
        if ($nodo instanceof Expr\FuncCall && $nodo->name instanceof Node\Name) {
            return strtolower($nodo->name->getLast()) === 'request' && $nodo->args === [];
        }
        // $this->getRequest()
        if ($nodo instanceof Expr\MethodCall && $nodo->name instanceof Node\Identifier) {
            return $nodo->name->toLowerString() === 'getrequest';
        }
        return false;
    }

    public function esThis(Node $nodo): bool
    {
        return $nodo instanceof Expr\Variable && $nodo->name === 'this';
    }

    private function esAliasHelper(Node $nodo): bool
    {
        return $nodo instanceof Expr\Variable && is_string($nodo->name) && in_array(strtolower($nodo->name), self::ALIAS_HELPERS, true);
    }

    private function cuelgaDeThis(Node $nodo): bool
    {
        while ($nodo instanceof Expr\PropertyFetch || $nodo instanceof Expr\MethodCall) {
            $nodo = $nodo->var;
        }
        return $this->esThis($nodo);
    }
}
