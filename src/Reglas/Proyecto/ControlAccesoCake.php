<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\If_;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PhpParser\PrettyPrinter\Standard;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Severidad;

/**
 * Heurísticas conservadoras para fallos de control de acceso frecuentes en CakePHP.
 * No sustituye una revisión de políticas/propiedad de cada recurso.
 */
final class ControlAccesoCake extends ReglaProyectoBase
{
    private const ACCIONES_SENSIBLES = [
        'delete', 'validarsolicitud', 'getfichajesusuario', 'getdatafichaje',
        'getfichajescontiguos', 'worked', 'approve', 'reject', 'resetpin',
        'setactiveuser', 'removedirectory',
    ];

    public function id(): string { return 'CONTROL_ACCESO_CAKE'; }
    public function titulo(): string { return 'Control de acceso CakePHP'; }

    protected function revisar(): void
    {
        if (!$this->proyecto->esCake()) {
            return;
        }
        $this->revisarAllowlist();
        $this->revisarAccionesHeredadasDeArchivo();
        $this->revisarIdentidadSobrescritaCake();
        $this->revisarGestionRolesSinAutorizacion();
        $this->revisarEscaladaRolPorAutoedicion();
        $this->revisarCorreccionFichajesConPropietarioAlterable();
        $this->revisarFichajePublicoConMetadatosAsignables();
    }

    private function revisarAllowlist(): void
    {
        $raiz = $this->proyecto->rutaAbsoluta('src/Controller');
        if (!is_dir($raiz)) {
            return;
        }
        $iterador = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($raiz, \FilesystemIterator::SKIP_DOTS)
        );
        foreach ($iterador as $fichero) {
            if (!$fichero->isFile() || !str_ends_with($fichero->getFilename(), '.php')) {
                continue;
            }
            $relativa = ltrim(substr($fichero->getPathname(), strlen($this->proyecto->ruta)), '/');
            $contenido = $this->proyecto->leer($relativa);
            if ($contenido === null) {
                continue;
            }
            foreach ($this->metodos($contenido) as $metodo) {
                if ($metodo->name->toString() !== 'beforeFilter' || $metodo->stmts === null) {
                    continue;
                }
                $cuerpo = $this->textoNodo($contenido, $metodo);
                if (!preg_match('/\$([A-Za-z_]\w*)\s*=\s*\[(.*?)\]\s*;/s', $cuerpo, $array)) {
                    continue;
                }
                if (!preg_match('/->\s*allow\s*\(\s*\$' . preg_quote($array[1], '/') . '\s*\)/i', $cuerpo)) {
                    continue;
                }
                preg_match_all('/[\'\"]([A-Za-z_]\w*)[\'\"]/', $array[2], $acciones, PREG_OFFSET_CAPTURE);
                foreach ($acciones[1] as [$accion, $offset]) {
                    if (!in_array(strtolower($accion), self::ACCIONES_SENSIBLES, true)) {
                        continue;
                    }
                    $metodoAccion = $this->buscarMetodo($contenido, $accion);
                    if ($metodoAccion !== null && $this->tieneControlExplicito($metodoAccion)) {
                        continue;
                    }
                    $inicioLista = strpos($cuerpo, $array[2]);
                    $linea = $metodo->getStartLine() + substr_count(substr($cuerpo, 0, ($inicioLista === false ? 0 : $inicioLista) + $offset), "\n");
                    $this->reportar(
                        Severidad::ALTA,
                        $relativa,
                        $linea,
                        "La acción '{$accion}' aparece en Auth::allow() y no se aprecia una comprobación explícita de rol o propiedad en su método. Auth::allow permite acceso sin sesión.",
                        'Retira la acción de la lista pública o añade una autorización servidor-side que compruebe rol y propiedad del recurso. Para acciones de escritura, limita también los métodos HTTP y conserva CSRF.',
                        "Auth->allow(... {$accion} ...)",
                        Certeza::PROBABLE
                    );
                }
            }
        }
    }

    private function revisarAccionesHeredadasDeArchivo(): void
    {
        $rutas = $this->proyecto->leer('config/routes.php') ?? '';
        if (!preg_match('/->\s*fallbacks?\s*\(/i', $rutas)) {
            return;
        }
        $relativa = 'src/Controller/AppController.php';
        $contenido = $this->proyecto->leer($relativa);
        if ($contenido === null) {
            return;
        }
        $metodo = $this->buscarMetodo($contenido, 'removeDirectory');
        if ($metodo === null || !$metodo->isPublic() || $metodo->stmts === null) {
            return;
        }
        $cuerpo = $this->textoNodo($contenido, $metodo);
        $parametros = $metodo->getParams();
        $parametro = isset($parametros[0]->var->name) && is_string($parametros[0]->var->name)
            ? $parametros[0]->var->name
            : null;
        if (!preg_match('/\b(?:unlink|rmdir)\s*\(/i', $cuerpo)
            || ($parametro !== null && !str_contains($cuerpo, '$' . $parametro))) {
            return;
        }
        $this->reportar(
            Severidad::ALTA,
            $relativa,
            $metodo->getStartLine(),
            'AppController expone una acción pública heredable que elimina ficheros/directorios usando una ruta recibida; las rutas fallback pueden convertirla en una acción despachable.',
            'Elimina esta funcionalidad del controlador base, hazla privada/protegida o exige una ruta canónica contenida en un directorio permitido y autorización explícita.',
            'public function removeDirectory(...)',
            Certeza::PROBABLE
        );
        $this->revisarControladoresSinPadre();
    }

    private function revisarControladoresSinPadre(): void
    {
        $raiz = $this->proyecto->rutaAbsoluta('src/Controller');
        $iterador = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($raiz, \FilesystemIterator::SKIP_DOTS)
        );
        foreach ($iterador as $fichero) {
            if (!$fichero->isFile() || !str_ends_with($fichero->getFilename(), '.php')
                || $fichero->getFilename() === 'AppController.php') {
                continue;
            }
            $relativa = ltrim(substr($fichero->getPathname(), strlen($this->proyecto->ruta)), '/');
            $contenido = $this->proyecto->leer($relativa) ?? '';
            if (!preg_match('/class\s+\w+\s+extends\s+AppController\b/', $contenido)) {
                continue;
            }
            $metodos = $this->metodos($contenido);
            $initialize = $this->metodoPorNombre($metodos, 'initialize');
            $beforeFilter = $this->metodoPorNombre($metodos, 'beforeFilter');
            if ($initialize === null || $beforeFilter === null) {
                continue;
            }
            $initTexto = $this->textoNodo($contenido, $initialize);
            $filterTexto = $this->textoNodo($contenido, $beforeFilter);
            if (preg_match('/parent\s*::\s*initialize\s*\(/i', $initTexto)
                || preg_match('/parent\s*::\s*beforeFilter\s*\(/i', $filterTexto)) {
                continue;
            }
            $this->reportar(
                Severidad::CRITICA,
                $relativa,
                $initialize->getStartLine(),
                'El controlador sobrescribe initialize() y beforeFilter() sin llamar al padre. Al heredar removeDirectory() desde AppController y existir rutas fallback, la acción heredada puede quedar fuera de la autenticación y filtros comunes.',
                'Llama a parent::initialize() y parent::beforeFilter() cuando corresponda, o elimina la acción heredada peligrosa y define controles explícitos en este controlador.',
                'initialize() / beforeFilter() sin llamada al padre'
            );
        }
    }

    private function revisarIdentidadSobrescritaCake(): void
    {
        $raiz = $this->proyecto->rutaAbsoluta('src/Controller');
        if (!is_dir($raiz)) return;
        $iterador = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($raiz, \FilesystemIterator::SKIP_DOTS)
        );
        foreach ($iterador as $fichero) {
            if (!$fichero->isFile() || !str_ends_with($fichero->getFilename(), '.php')) continue;
            $relativa = ltrim(substr($fichero->getPathname(), strlen($this->proyecto->ruta)), '/');
            $contenido = $this->proyecto->leer($relativa) ?? '';
            foreach ($this->metodos($contenido) as $metodo) {
                if ($metodo->stmts === null) continue;
                $cuerpo = $this->textoNodo($contenido, $metodo);
                $identidad = preg_match('/\\$this\\s*->\\s*Auth\\s*->\\s*user\\s*\\(\\s*[\'\\"]id[\'\\"]/', $cuerpo)
                    || preg_match('/\\$(?:this\\s*->\\s*)?(?:loggedIn|user)\\s*->\\s*id/', $cuerpo)
                    || preg_match('/\\$(?:loggedIn|user)\\s*\\[\\s*[\'\\"]id[\'\\"]\\s*\\]/', $cuerpo);
                $datosBrutos = preg_match('/\\$(?:filtrado|data)\\s*=\\s*\\$this\\s*->\\s*request\\s*->\\s*getData\\s*\\(\\s*\\)/', $cuerpo)
                    && preg_match('/\\$(?:filtrado|data)\\s*\\[\\s*[\'\\"]user_id[\'\\"]\\s*\\]/', $cuerpo)
                    && preg_match('/\\$conditions\\s*\\[[^\\]]*user_id[^\\]]*\\]\\s*=\\s*\\$(?:filtrado|data)\\s*\\[\\s*[\'\\"]user_id[\'\\"]/', $cuerpo);
                $entradaDirecta = preg_match('/(?:\\$userId|\\$conditions\\s*\\[[^\\]]*user_id[^\\]]*\\])\\s*=\\s*[^;]*(?:getData\\s*\\(\\s*[\'\\"]user_id[\'\\"]|\\$data\\s*\\[\\s*[\'\\"]user_id[\'\\"])/', $cuerpo);
                if (!$identidad || (!$datosBrutos && !$entradaDirecta)) continue;
                $parametrosMetodo = array_map(static fn ($parametro) => $parametro->var->name ?? null, $metodo->getParams());
                $esFiltroPrivilegiadoSinIdRuta = !in_array('userId', $parametrosMetodo, true)
                    && preg_match('/in_array\\s*\\([^;]*role_id[^;]*\\[\\s*1\\s*,\\s*3\\s*\\]/i', $cuerpo);
                if ($esFiltroPrivilegiadoSinIdRuta) continue;
                $posAuth = strpos($cuerpo, 'Auth->user');
                if ($posAuth === false) $posAuth = strpos($cuerpo, 'loggedIn->id');
                if ($posAuth === false) $posAuth = strpos($cuerpo, 'user->id');
                $posEntrada = preg_match('/(?:getData\\s*\\(\\s*\\)|getData\\s*\\(\\s*[\'\\"]user_id[\'\\"])/i', $cuerpo, $m, PREG_OFFSET_CAPTURE)
                    ? $m[0][1] : false;
                if ($posAuth === false || $posEntrada === false || $posEntrada < $posAuth) continue;
                $this->reportar(
                    Severidad::ALTA,
                    $relativa,
                    $metodo->getStartLine(),
                    'El método comprueba o utiliza la identidad autenticada y después permite que user_id recibido por POST sustituya el identificador empleado para filtrar o modificar datos. Posible IDOR por sobrescritura del usuario objetivo.',
                    'No aceptes user_id del cliente para operaciones propias. Usa el ID de la sesión; si un rol gestor puede elegir usuario, exige autorización explícita antes de aplicar el filtro.',
                    $metodo->name->toString() . '()',
                    Certeza::PROBABLE
                );
            }
        }
    }

    /**
     * Un usuario puede editar su propio registro; si User admite todos los campos,
     * el patchEntity del POST puede permitirle cambiar su role_id.
     */
    private function revisarEscaladaRolPorAutoedicion(): void
    {
        $relativa = 'src/Controller/Admin/UsersController.php';
        $contenido = $this->proyecto->leer($relativa);
        $entidad = $this->proyecto->leer('src/Model/Entity/User.php') ?? '';
        if ($contenido === null || !preg_match('/[\'"]\*[\'"]\s*=>\s*true/', $entidad)) {
            return;
        }

        $metodo = $this->buscarMetodo($contenido, 'edit');
        if ($metodo === null || $metodo->stmts === null) {
            return;
        }
        $cuerpo = $this->textoNodo($contenido, $metodo);
        $leeDatos = preg_match('/\$user_data\s*=\s*\$this->request->getData\s*\(\s*\)/i', $cuerpo);
        $asignaEntidad = preg_match('/patchEntity\s*\(\s*\$user\s*,\s*\$user_data\s*\)/i', $cuerpo);
        $permiteAutoedicion = preg_match('/\$loggedIn\s*=\s*\$this->Auth->user\s*\(\s*\)/i', $cuerpo)
            && preg_match('/\$loggedIn\s*\[\s*[\'"]role_id[\'"]\s*\]\s*!=\s*1/i', $cuerpo)
            && preg_match('/(?:\$id|\$user->id)\s*!=\s*\$loggedIn\s*\[\s*[\'"]id[\'"]\s*\]/i', $cuerpo);
        $filtraRol = preg_match('/unset\s*\(\s*\$user_data\s*\[\s*[\'"]role_id[\'"]\s*\]\s*\)/i', $cuerpo)
            || preg_match('/patchEntity\s*\([^;]*[\'"]fields[\'"]\s*=>/is', $cuerpo);

        if (!$leeDatos || !$asignaEntidad || !$permiteAutoedicion || $filtraRol) {
            return;
        }

        $this->reportar(
            Severidad::ALTA,
            $relativa,
            $metodo->getStartLine(),
            'La acción edit() permite que un usuario modifique su propio registro y pasa el POST completo a patchEntity(). Como User declara $_accessible = [\'*\' => true], el usuario puede incluir role_id y elevar sus privilegios.',
            'No permitas editar role_id desde el formulario de perfil. Usa una allowlist explícita y reserva los cambios de rol para una acción exclusiva de administradores.',
            'edit(): patchEntity($user, $user_data)',
            Certeza::PROBABLE
        );
    }

    /**
     * Comprueba que la validación de propiedad no quede anulada por el payload.
     * El usuario carga un fichaje propio, pero después aplica todos los campos POST
     * a una entidad cuya allowlist permite cualquier atributo.
     */
    private function revisarCorreccionFichajesConPropietarioAlterable(): void
    {
        $relativa = 'src/Controller/Admin/ActividadController.php';
        $contenido = $this->proyecto->leer($relativa);
        $entidad = $this->proyecto->leer('src/Model/Entity/ActividadConsulta.php') ?? '';
        if ($contenido === null || !preg_match('/[\'"]\*[\'"]\s*=>\s*true/', $entidad)) {
            return;
        }

        $metodo = $this->buscarMetodo($contenido, 'correct');
        if ($metodo === null || $metodo->stmts === null) {
            return;
        }
        $cuerpo = $this->textoNodo($contenido, $metodo);
        $compruebaPropiedad = preg_match('/->\s*user_id\s*!=\s*\$this->Auth->user\s*\(\s*[\'"]id[\'"]\s*\)/i', $cuerpo);
        $recibeDatos = preg_match('/\$correcciones\s*=\s*\$this->request->getData\s*\(\s*\)/i', $cuerpo);
        $aplicaDatos = preg_match('/newEntity\s*\(\s*\$correcciones\s*\)/i', $cuerpo)
            && preg_match('/\$cambios\s*=\s*\$correcciones/i', $cuerpo)
            && preg_match('/aplicarCambio\s*\(\s*\$actividad_erronea\s*,\s*\$cambios\s*\)/i', $cuerpo);
        $protegePropietario = preg_match('/unset\s*\(\s*\$correcciones\s*\[\s*[\'"]user_id[\'"]\s*\]\s*\)/i', $cuerpo)
            || preg_match('/\$correcciones\s*\[\s*[\'"]user_id[\'"]\s*\]\s*=\s*(?:\$this->Auth->user\s*\(\s*[\'"]id[\'"]\s*\)|\$actividad_erronea->user_id)/i', $cuerpo);

        if (!$compruebaPropiedad || !$recibeDatos || !$aplicaDatos || $protegePropietario) {
            return;
        }

        $this->reportar(
            Severidad::ALTA,
            $relativa,
            $metodo->getStartLine(),
            'La acción correct() comprueba que el fichaje inicial pertenece al usuario autenticado, pero después aplica correcciones POST sin filtrar user_id a una entidad ActividadConsulta con $_accessible = [\'*\' => true]. El cliente puede cambiar el propietario del registro o crear una corrección para otro usuario.',
            'No aceptes user_id ni metadatos de auditoría desde el cliente. Fija user_id al propietario autenticado y construye una allowlist explícita antes de llamar a newEntity()/aplicarCambio().',
            'correct(): newEntity($correcciones) / aplicarCambio(..., $cambios)',
            Certeza::PROBABLE
        );
    }

    /**
     * El punto de fichaje público copia el POST completo a ActividadConsulta.
     * Los campos de auditoría no sobrescritos permiten ocultar o falsear registros.
     */
    private function revisarFichajePublicoConMetadatosAsignables(): void
    {
        $relativa = 'src/Controller/WebController.php';
        $contenido = $this->proyecto->leer($relativa);
        $entidad = $this->proyecto->leer('src/Model/Entity/ActividadConsulta.php') ?? '';
        $tabla = $this->proyecto->leer('src/Model/Table/ActividadConsultaTable.php') ?? '';
        if ($contenido === null || !preg_match('/[\'"]\*[\'"]\s*=>\s*true/', $entidad)) {
            return;
        }

        $filtro = $this->buscarMetodo($contenido, 'beforeFilter');
        $metodo = $this->buscarMetodo($contenido, 'index');
        if ($filtro === null || $metodo === null || $metodo->stmts === null) {
            return;
        }
        $cuerpoFiltro = $this->textoNodo($contenido, $filtro);
        $cuerpo = $this->textoNodo($contenido, $metodo);
        if (!preg_match('/\$actions\s*=\s*\[(.*?)\]/s', $cuerpoFiltro, $acciones)
            || !preg_match('/[\'"]index[\'"]/', $acciones[1])
            || !preg_match('/->\s*allow\s*\(\s*\$actions\s*\)/i', $cuerpoFiltro)
            || !preg_match('/\$actividad_data\s*=\s*\$this->request->getData\s*\(\s*\)/i', $cuerpo)
            || !preg_match('/patchEntity\s*\(\s*\$actividadConsulta\s*,\s*\$actividad_data\s*\)/i', $cuerpo)
            || !preg_match('/\$actividad_data\s*\[\s*[\'"]user_id[\'"]\s*\]\s*=\s*\$user->id/i', $cuerpo)) {
            return;
        }

        $camposAuditoria = ['borrado', 'vigente', 'corregido', 'id_usuario_modificador', 'borrado_por'];
        $camposUsados = array_values(array_filter($camposAuditoria, static fn ($campo) => preg_match('/\b' . preg_quote($campo, '/') . '\b/', $tabla)));
        if ($camposUsados === []) {
            return;
        }
        foreach ($camposUsados as $campo) {
            if (preg_match('/unset\s*\(\s*\$actividad_data\s*\[\s*[\'"]' . preg_quote($campo, '/') . '[\'"]\s*\]\s*\)/i', $cuerpo)
                || preg_match('/\$actividad_data\s*\[\s*[\'"]' . preg_quote($campo, '/') . '[\'"]\s*\]\s*=\s*(?:0|1|null|false|true)\s*;/i', $cuerpo)) {
                unset($camposUsados[array_search($campo, $camposUsados, true)]);
            }
        }
        if ($camposUsados === []) {
            return;
        }

        $this->reportar(
            Severidad::ALTA,
            $relativa,
            $metodo->getStartLine(),
            'El punto de fichaje público pasa el POST completo a ActividadConsulta, cuya entidad permite asignar cualquier campo. Aunque fija user_id y varios datos operativos, deja campos de auditoría como ' . implode(', ', $camposUsados) . ' bajo control del cliente; pueden ocultarse registros o falsearse su historial.',
            'No pases el POST completo a patchEntity(). Construye un array nuevo solo con los campos operativos permitidos y asigna los metadatos de auditoría exclusivamente en servidor.',
            'patchEntity($actividadConsulta, $actividad_data)',
            Certeza::PROBABLE
        );
    }

    /**
     * AuthComponent no ejecuta isAuthorized() por el mero hecho de que exista:
     * necesita un adaptador en la opción authorize. Detecta CRUD de roles sin guardas.
     */
    private function revisarGestionRolesSinAutorizacion(): void
    {
        $rutas = $this->proyecto->leer('config/routes.php') ?? '';
        if (!preg_match('/->\s*fallbacks?\s*\(/i', $rutas)
            && !preg_match('/RolesController|controller\s*=>\s*[\'"]Roles[\'"]/i', $rutas)) {
            return;
        }

        $appController = $this->proyecto->leer('src/Controller/AppController.php') ?? '';
        if (!preg_match('/loadComponent\s*\(\s*[\'"]Auth[\'"]\s*,/i', $appController)) {
            return;
        }
        if (preg_match('/[\'"]authorize[\'"]\s*=>|->\s*setConfig\s*\(\s*[\'"]authorize[\'"]/i', $appController)
            || preg_match('/->\s*isAuthorized\s*\(/i', $appController)) {
            return;
        }
        $filtroBase = $this->buscarMetodo($appController, 'beforeFilter');
        if ($filtroBase !== null && $this->tieneControlExplicito($filtroBase)) {
            return;
        }

        $relativa = 'src/Controller/Admin/RolesController.php';
        $contenido = $this->proyecto->leer($relativa);
        if ($contenido === null || !preg_match('/class\s+RolesController\s+extends\s+AppController\b/', $contenido)) {
            return;
        }
        $filtroRoles = $this->buscarMetodo($contenido, 'beforeFilter');
        if ($filtroRoles !== null && $this->tieneControlExplicito($filtroRoles)) {
            return;
        }

        foreach (['add', 'edit', 'delete'] as $accion) {
            $metodo = $this->buscarMetodo($contenido, $accion);
            if ($metodo === null || !$metodo->isPublic() || $this->tieneControlExplicito($metodo)) {
                continue;
            }
            $this->reportar(
                Severidad::ALTA,
                $relativa,
                $metodo->getStartLine(),
                "La acción '{$accion}' de RolesController no comprueba el rol del usuario. AppController define isAuthorized(), pero AuthComponent no configura ningún adaptador 'authorize', por lo que ese método no se ejecuta automáticamente; cualquier usuario autenticado puede alcanzar el CRUD de roles.",
                'Configura un adaptador de autorización compatible o comprueba explícitamente el rol administrador en cada acción de gestión de roles.'
            );
            return;
        }
    }

    /** @return list<ClassMethod> */
    private function metodos(string $contenido): array
    {
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($contenido);
            return $ast === null ? [] : (new NodeFinder())->findInstanceOf($ast, ClassMethod::class);
        } catch (\Throwable) {
            return [];
        }
    }

    private function buscarMetodo(string $contenido, string $nombre): ?ClassMethod
    {
        return $this->metodoPorNombre($this->metodos($contenido), $nombre);
    }

    /** @param list<ClassMethod> $metodos */
    private function metodoPorNombre(array $metodos, string $nombre): ?ClassMethod
    {
        foreach ($metodos as $metodo) {
            if (strcasecmp($metodo->name->toString(), $nombre) === 0) {
                return $metodo;
            }
        }
        return null;
    }

    private function textoNodo(string $contenido, ClassMethod $metodo): string
    {
        $inicio = $metodo->getStartFilePos();
        $fin = $metodo->getEndFilePos();
        return $inicio >= 0 && $fin >= $inicio ? substr($contenido, $inicio, $fin - $inicio + 1) : '';
    }

    private function tieneControlExplicito(ClassMethod $metodo): bool
    {
        if ($metodo->stmts === null) {
            return false;
        }
        $texto = (new Standard())->prettyPrint([$metodo]);
        if (preg_match('/->\s*authorize\s*\(|Gate\s*::\s*authorize|isAuthorized\s*\(/i', $texto)) {
            return true;
        }
        $impresora = new Standard();
        foreach ((new NodeFinder())->findInstanceOf($metodo->stmts, If_::class) as $condicional) {
            $condicion = $impresora->prettyPrintExpr($condicional->cond);
            if (preg_match('/isAdmin|isAuthorized|authorize\s*\(|Gate\s*::|role_id/i', $condicion)) {
                return true;
            }
            if (preg_match('/Auth\s*->\s*user|Auth\s*::\s*user/i', $condicion)
                && preg_match('/user_id|userId|->\s*id|[\'\"]id[\'\"]|\$id/i', $condicion)) {
                return true;
            }
        }
        return false;
    }
}
