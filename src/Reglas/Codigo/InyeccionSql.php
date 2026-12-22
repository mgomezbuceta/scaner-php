<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Clasificador;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class InyeccionSql extends ReglaBase
{
    /** Métodos del query builder de Laravel que insertan SQL literal. */
    private const METODOS_RAW = [
        'whereraw', 'orwhereraw', 'havingraw', 'orhavingraw', 'orderbyraw', 'selectraw',
        'groupbyraw', 'fromraw', 'joinraw', 'raw',
    ];

    /** DB::xxx() que ejecutan SQL sin el builder. */
    private const ESTATICOS_DB = [
        'raw', 'select', 'selectone', 'selectresultsets', 'insert', 'update', 'delete',
        'statement', 'unprepared', 'affectingstatement', 'scalar', 'cursor',
    ];

    /** Métodos de conexión/PDO que reciben SQL como primer argumento. */
    private const METODOS_CONEXION = ['executequery', 'executestatement', 'query', 'exec', 'prepare', 'unprepared', 'statement', 'affectingstatement', 'selectone', 'rawquery', 'multi_query', 'real_query', 'querysingle'];

    /** Métodos de CakePHP ORM donde un string/clave de array se interpreta como SQL. */
    private const METODOS_CAKE = ['where', 'andwhere', 'orwhere', 'having', 'andhaving', 'order', 'orderby', 'orderasc', 'orderdesc', 'group', 'groupby', 'select', 'newexpr', 'wherenotnull', 'wherenull', 'join', 'leftjoin', 'innerjoin'];

    /** Métodos de Laravel donde un argumento se usa como identificador (columna). */
    private const METODOS_IDENTIFICADOR = ['orderby', 'groupby', 'select', 'addselect', 'pluck', 'latest', 'oldest', 'sortby', 'table', 'from', 'join', 'leftjoin', 'rightjoin'];

    /** Funciones nativas de bases de datos. */
    private const FUNCIONES = ['mysqli_query' => 1, 'mysqli_real_query' => 1, 'mysqli_multi_query' => 1, 'pg_query' => 1, 'sqlite_query' => 1, 'mysql_query' => 0,
        'mysqli_prepare' => 1, 'mysqli_execute_query' => 1, 'pg_query_params' => 1, 'pg_prepare' => 2, 'pg_send_query' => 1,
        'sqlsrv_query' => 1, 'sqlsrv_prepare' => 1, 'odbc_exec' => 1, 'odbc_prepare' => 1, 'oci_parse' => 1];

    public function id(): string
    {
        return 'SQL_INYECCION';
    }

    public function titulo(): string
    {
        return 'Posible inyección SQL';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        // Los nombres de tabla en DB::table() son identificadores, no valores enlazables.
        if ($this->claseEstatica($nodo) === 'db' && $this->metodo($nodo) === 'table') {
            $tabla = $this->arg($nodo, 0);
            if ($ctx->nivel($tabla) === Nivel::CONTAMINADO) {
                $ctx->reportar(
                    $this,
                    Severidad::MEDIA,
                    $nodo,
                    'El nombre de tabla de DB::table() procede de la entrada del usuario. Los identificadores no se pueden enlazar como parámetros.',
                    'Valida el nombre de tabla contra una lista blanca fija antes de pasarlo al query builder.'
                );
            }
            return;
        }

        // DB::raw(), DB::select(), DB::statement()...
        if ($this->claseEstatica($nodo) === 'db' && in_array($this->metodo($nodo), self::ESTATICOS_DB, true)) {
            $this->evaluarSql($ctx, $nodo, $this->argumentoSql($nodo, 0), 'DB::' . ($nodo->name instanceof Node\Identifier ? $nodo->name->toString() : '') . '()');
            return;
        }

        $funcion = $this->funcion($nodo);
        if ($funcion !== null && isset(self::FUNCIONES[$funcion])) {
            $indiceSql = match ($funcion) {
                // pg_query() admite tanto pg_query($sql) como pg_query($connection, $sql).
                'pg_query' => count($nodo->args) === 1 ? 0 : 1,
                // La conexión es opcional también en estas dos.
                'pg_query_params' => count($nodo->args) === 2 ? 0 : 1,
                'pg_prepare' => count($nodo->args) === 2 ? 1 : 2,
                // En la extensión SQLite antigua, la consulta es siempre el primer argumento.
                'sqlite_query' => 0,
                default => self::FUNCIONES[$funcion],
            };
            $this->evaluarSql($ctx, $nodo, $this->argPorNombre($nodo, 'query', $indiceSql), $funcion . '()');
            return;
        }

        // User::whereRaw(...), User::selectRaw(...): Eloquent los reenvía al query builder.
        if ($nodo instanceof Expr\StaticCall && $this->metodo($nodo) !== 'raw'
            && in_array($this->metodo($nodo), self::METODOS_RAW, true)) {
            $this->evaluarSql($ctx, $nodo, $this->argumentoSql($nodo, 0), "::{$this->nombreOriginal($nodo)}()");
            return;
        }

        if (!$nodo instanceof Expr\MethodCall && !$nodo instanceof Expr\NullsafeMethodCall) {
            return;
        }
        $metodo = $this->metodo($nodo) ?? '';

        // DB::connection('x')->update(...) recibe SQL igual que DB::update(...).
        if ($this->claseEstatica($nodo->var) === 'db' && $this->metodo($nodo->var) === 'connection'
            && in_array($metodo, self::ESTATICOS_DB, true)) {
            $this->evaluarSql($ctx, $nodo, $this->arg($nodo, 0), "DB::connection()->{$this->nombreOriginal($nodo)}()");
            return;
        }

        // CakePHP: las condiciones de updateAll()/deleteAll() siguen las mismas reglas que where().
        if ($ctx->proyecto->esCake() && in_array($metodo, ['updateall', 'deleteall'], true)) {
            $condiciones = $this->argPorNombre($nodo, 'conditions', $metodo === 'updateall' ? 1 : 0);
            $this->evaluarCondicionCake($ctx, $nodo, $condiciones, "->{$this->nombreOriginal($nodo)}()");
            return;
        }

        if (in_array($metodo, self::METODOS_RAW, true)) {
            $this->evaluarSql($ctx, $nodo, $this->argumentoSql($nodo, 0), "->{$this->nombreOriginal($nodo)}()");
            return;
        }

        if ($metodo === 'select') {
            $esConexion = $this->esConexionSql($nodo->var, $ctx);
            if ($esConexion === true) {
                $this->evaluarSql($ctx, $nodo, $this->argumentoSql($nodo, 0), '->select() de conexión');
                return;
            }
            if ($esConexion === null && $ctx->nivel($this->arg($nodo, 0)) === Nivel::CONTAMINADO) {
                $ctx->reportar(
                    $this,
                    Severidad::MEDIA,
                    $nodo,
                    'El argumento de ->select() está controlado por el usuario, pero no se ha podido determinar si el receptor es una conexión SQL o un query builder.',
                    'Comprueba el tipo del receptor. Si es una conexión, utiliza bindings; si es un query builder, valida las columnas contra una lista blanca.'
                );
                return;
            }
        }

        // CakePHP Connection::execute() recibe SQL como primer argumento.
        // En PDOStatement::execute() y en servicios de aplicación suele recibir parámetros/datos.
        if ($metodo === 'execute' && $ctx->proyecto->esCake()) {
            $sql = $this->arg($nodo, 0);
            $esConexion = $this->esConexionSql($nodo->var, $ctx) === true;
            $esCadenaSqlConstruida = $sql instanceof Expr\BinaryOp\Concat
                || $sql instanceof Node\Scalar\InterpolatedString
                || ($sql instanceof Expr\FuncCall
                    && in_array($this->funcion($sql), ['sprintf', 'vsprintf', 'str_replace', 'implode', 'strtr'], true))
                || ($sql instanceof Expr\Variable && $ctx->nivel($sql) === Nivel::DINAMICO);
            if ($sql !== null && ($esConexion || $esCadenaSqlConstruida)) {
                $this->evaluarSql($ctx, $nodo, $sql, '->execute() de conexión CakePHP');
            }
            return;
        }

        if (in_array($metodo, self::METODOS_CONEXION, true)) {
            $sql = $this->argumentoSql($nodo, 0);
            // $query->execute() / $tabla->query() sin argumentos o con arrays de parámetros no son SQL.
            $nivelSql = $sql === null ? Nivel::SEGURO : $ctx->nivel($sql);
            $pareceSql = $sql !== null && (
                $this->pareceSql($ctx, $sql)
                || ($metodo !== 'execute' && $nivelSql === Nivel::CONTAMINADO)
            );
            if ($pareceSql && !$ctx->clasificador->esObjetoRequest($nodo->var)) {
                $this->evaluarSql($ctx, $nodo, $sql, "->{$this->nombreOriginal($nodo)}()");
            }
            return;
        }

        if ($ctx->proyecto->esCake() && in_array($metodo, self::METODOS_CAKE, true)) {
            foreach ($this->args($nodo) as $arg) {
                $this->evaluarCondicionCake($ctx, $nodo, $arg, "->{$this->nombreOriginal($nodo)}()");
            }
            return;
        }

        if ($ctx->proyecto->esCake() && $metodo === 'find') {
            $opciones = $this->argPorNombre($nodo, 'options', 1);
            if ($opciones instanceof Expr\Array_) {
                foreach ($opciones->items as $item) {
                    if ($item?->key instanceof Node\Scalar\String_ && in_array($item->key->value, ['conditions', 'order', 'group', 'fields', 'having'], true)) {
                        $this->evaluarCondicionCake($ctx, $nodo, $item->value, "find('{$item->key->value}')");
                    }
                }
            }
            return;
        }

        if ($ctx->proyecto->esLaravel() && in_array($metodo, self::METODOS_IDENTIFICADOR, true)) {
            $columna = $this->arg($nodo, 0);
            if ($ctx->nivel($columna) === Nivel::CONTAMINADO) {
                $ctx->reportar(
                    $this,
                    Severidad::MEDIA,
                    $nodo,
                    "El nombre de columna de ->{$metodo}() procede de la entrada del usuario. Los identificadores no se pueden enlazar como parámetros.",
                    'Valida la columna contra una lista blanca fija (in_array con strict) antes de pasarla al builder.'
                );
            }
        }
    }

    private function argumentoSql(Node $nodo, int $indice): ?Expr
    {
        $funcion = $this->funcion($nodo);
        $metodo = $this->metodo($nodo);

        $nombre = match (true) {
            $funcion !== null && isset(self::FUNCIONES[$funcion]) => 'query',
            $this->claseEstatica($nodo) === 'db' => $metodo === 'raw' ? 'value' : 'query',
            in_array($metodo, ['executequery', 'executestatement', 'rawquery'], true) => 'sql',
            $metodo === 'exec' => 'statement',
            in_array($metodo, self::METODOS_RAW, true) => in_array($metodo, ['selectraw', 'fromraw', 'joinraw'], true) ? 'expression' : 'sql',
            in_array($metodo, self::METODOS_CONEXION, true) => 'query',
            default => null,
        };

        return $nombre === null
            ? $this->arg($nodo, $indice)
            : $this->argPorNombre($nodo, $nombre, $indice);
    }

    /** Devuelve true para conexiones SQL, false para query builders y null si el tipo no se conoce. */
    private function esConexionSql(Node $receptor, Contexto $ctx): ?bool
    {
        $tipo = null;
        if ($receptor instanceof Expr\Variable && is_string($receptor->name)
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null && $ctx->metodoActual() !== null) {
            $tipo = $ctx->indiceMetodos->tipoVariable($ctx->claseActual(), $ctx->metodoActual(), $receptor->name);
        } elseif ($receptor instanceof Expr\PropertyFetch
            && $receptor->var instanceof Expr\Variable && $receptor->var->name === 'this'
            && $receptor->name instanceof Node\Identifier
            && $ctx->indiceMetodos !== null && $ctx->claseActual() !== null) {
            $tipo = $ctx->indiceMetodos->tipoPropiedad($ctx->claseActual(), $receptor->name->toString());
        }
        if ($tipo === null) {
            return null;
        }
        $tipo = strtolower(ltrim($tipo, chr(92)));
        if (in_array($tipo, [
            'pdo',
            'mysqli',
            'illuminate\database\connection',
            'illuminate\database\connectioninterface',
            'illuminate\database\mysqlconnection',
            'illuminate\database\postgresconnection',
            'illuminate\database\sqliteconnection',
            'cake\database\connection',
            'cake\database\connectioninterface',
        ], true)) {
            return true;
        }
        if (str_contains($tipo, '\query\builder') || str_contains($tipo, '\eloquent\builder')
            || str_contains($tipo, '\cake\orm\query')) {
            return false;
        }
        return null;
    }

    private function nombreOriginal(Node $nodo): string
    {
        return ($nodo instanceof Expr\MethodCall || $nodo instanceof Expr\NullsafeMethodCall || $nodo instanceof Expr\StaticCall) && $nodo->name instanceof Node\Identifier
            ? $nodo->name->toString()
            : '';
    }

    /**
     * ->execute()/->query() son nombres muy genéricos: solo se evalúan cuando el argumento
     * tiene forma de cadena construida (concatenación, interpolación, sprintf o variable concatenada).
     */
    private function pareceSql(Contexto $ctx, Expr $arg): bool
    {
        if ($arg instanceof Expr\BinaryOp\Concat || $arg instanceof Node\Scalar\InterpolatedString) {
            return true;
        }
        if ($arg instanceof Expr\FuncCall && in_array($this->funcion($arg), ['sprintf', 'vsprintf', 'str_replace', 'implode', 'strtr'], true)) {
            return true;
        }
        return $arg instanceof Expr\Variable
            && in_array($ctx->nivel($arg), [Nivel::CONTAMINADO, Nivel::DINAMICO], true);
    }

    private function evaluarSql(Contexto $ctx, Node $nodo, ?Expr $sql, string $donde): void
    {
        $nivel = $ctx->nivel($sql);
        if ($nivel === Nivel::CONTAMINADO && $ctx->nivel($sql, Clasificador::ESCAPADORES_SQL) !== Nivel::CONTAMINADO) {
            $ctx->reportar(
                $this,
                Severidad::MEDIA,
                $nodo,
                "Se construye SQL en {$donde} con datos de la petición escapados a mano. El escape solo protege si cada valor va entre comillas y la conexión usa el juego de caracteres correcto.",
                'Sustituye el escape manual por consultas parametrizadas; no dependen de las comillas ni del juego de caracteres.'
            );
        } elseif ($nivel === Nivel::CONTAMINADO) {
            $ctx->reportar(
                $this,
                Severidad::CRITICA,
                $nodo,
                "Se construye SQL en {$donde} con datos procedentes de la petición del usuario.",
                'Usa consultas parametrizadas: placeholders (?) o bindings con nombre, o el query builder sin métodos *Raw.',
                Certeza::PROBABLE
            );
        } elseif ($nivel === Nivel::DINAMICO) {
            $ctx->reportar(
                $this,
                Severidad::MEDIA,
                $nodo,
                "Se construye SQL dinámicamente (concatenación/interpolación) en {$donde}.",
                'Verifica el origen de cada variable y sustitúyelas por bindings. Si son identificadores, usa una lista blanca.'
            );
        }
    }

    /** En CakePHP, los strings y las claves de array de las condiciones se interpretan como SQL. */
    private function evaluarCondicionCake(Contexto $ctx, Node $nodo, ?Expr $condicion, string $donde): void
    {
        if ($condicion === null || $condicion instanceof Expr\Closure || $condicion instanceof Expr\ArrowFunction) {
            return;
        }
        if ($condicion instanceof Expr\Array_) {
            foreach ($condicion->items as $item) {
                if ($item === null) {
                    continue;
                }
                if ($item->key === null) {
                    // Elemento sin clave: es un fragmento SQL literal ('campo = 1') o una sub-condición.
                    $this->evaluarCondicionCake($ctx, $nodo, $item->value, $donde);
                } elseif ($item->key instanceof Node\Scalar\String_ && in_array(strtoupper(trim($item->key->value)), ['OR', 'AND', 'NOT'], true)) {
                    $this->evaluarCondicionCake($ctx, $nodo, $item->value, $donde);
                } else {
                    // La clave ('campo LIKE', 'campo >') se inserta tal cual en el SQL; el valor se enlaza.
                    // También se analiza si la clave es una expresión dinámica, no solo un literal.
                    $this->evaluarSql($ctx, $nodo, $item->key, $donde . ' (clave de condición)');
                }
            }
            return;
        }
        if ($condicion instanceof Expr\Ternary) {
            $this->evaluarCondicionCake($ctx, $nodo, $condicion->if ?? $condicion->cond, $donde);
            $this->evaluarCondicionCake($ctx, $nodo, $condicion->else, $donde);
            return;
        }
        if ($condicion instanceof Expr\Variable || $condicion instanceof Expr\MethodCall || $condicion instanceof Expr\PropertyFetch
            || $condicion instanceof Expr\FuncCall || $condicion instanceof Expr\ArrayDimFetch) {
            $escalar = $ctx->nivel($condicion);
            // Un string construido (p. ej. $sql = "campo = $x") se evalúa como SQL.
            if ($condicion instanceof Expr\Variable && $escalar === Nivel::DINAMICO) {
                $this->evaluarSql($ctx, $nodo, $condicion, $donde);
                return;
            }
            // Un array cuyas claves controla el usuario (p. ej. where($this->request->getQuery())).
            if ($ctx->clasificador->nivelClaves($condicion) === Nivel::CONTAMINADO) {
                $ctx->reportar($this, Severidad::CRITICA, $nodo,
                    "Las claves de la condición de {$donde} proceden de la petición del usuario: en CakePHP las claves se insertan tal cual en el SQL.",
                    'Construye el array de condiciones con claves fijas y usa los datos solo como valores.',
                    Certeza::PROBABLE);
            }
            return;
        }
        $this->evaluarSql($ctx, $nodo, $condicion, $donde);
    }
}
