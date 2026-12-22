<?php
declare(strict_types=1);

namespace ScanerPhp\Informe;

use ScanerPhp\Nucleo\TipoFramework;

/**
 * Explicación y ejemplo de corrección de cada regla. Los ejemplos son genéricos y están escritos
 * aquí: nunca contienen código del proyecto analizado.
 */
final class GuiaCorreccion
{
    /** regla => [CWE, qué puede ocurrir, código inseguro, código seguro, cómo comprobarlo] */
    private const REGLAS = [
        'SQL_INYECCION' => ['CWE-89',
            'Un atacante puede leer, modificar o borrar la base de datos alterando la consulta desde un formulario o una URL.',
            '$pdo->query("SELECT * FROM usuarios WHERE email = \'" . $_GET[\'email\'] . "\'");',
            "\$consulta = \$pdo->prepare('SELECT * FROM usuarios WHERE email = ?');\n\$consulta->execute([\$_GET['email']]);",
            'En un entorno de pruebas, envía una comilla simple en el parámetro: no debe producir un error SQL ni cambiar los resultados.'],
        'COMANDO_INYECCION' => ['CWE-78',
            'Un atacante puede ejecutar órdenes en el servidor con los permisos de PHP.',
            "exec('convert ' . \$_GET['fichero'] . ' salida.png');",
            "proc_open(['convert', \$rutaValidada, 'salida.png'], \$descriptores, \$tuberias);",
            'En pruebas, envía «; id» en el parámetro: debe tratarse como texto y no ejecutarse.'],
        'CODIGO_EJECUCION' => ['CWE-94',
            'Un atacante puede elegir qué código o función ejecuta la aplicación.',
            "\$accion = \$_GET['accion'];\n\$accion();",
            "match (\$_GET['accion'] ?? '') {\n    'listar' => listar(),\n    'exportar' => exportar(),\n    default => throw new InvalidArgumentException('Acción no válida'),\n};",
            'Envía el nombre de una función no prevista: la aplicación debe rechazarlo.'],
        'DESERIALIZACION_INSEGURA' => ['CWE-502',
            'Un dato manipulado puede crear objetos arbitrarios y llegar a ejecutar código.',
            "unserialize(\$_COOKIE['preferencias']);",
            "json_decode(\$_COOKIE['preferencias'], true, 16, JSON_THROW_ON_ERROR);",
            'Comprueba que un valor serializado que contiene un objeto se rechaza.'],
        'XXE' => ['CWE-611',
            'Un XML manipulado puede leer ficheros del servidor o provocar peticiones a la red interna.',
            '$dom->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);',
            '$dom->loadXML($xml, LIBXML_NONET);',
            'Procesa en pruebas un XML con una entidad externa: no debe resolverse.'],
        'INCLUSION_FICHEROS' => ['CWE-98',
            'Un atacante puede cargar ficheros no previstos y, en algunos casos, ejecutar código.',
            "include 'paginas/' . \$_GET['pagina'] . '.php';",
            "\$paginas = ['inicio' => 'inicio.php', 'contacto' => 'contacto.php'];\ninclude 'paginas/' . (\$paginas[\$_GET['pagina'] ?? ''] ?? 'error.php');",
            'Envía «../» en el parámetro: debe mostrarse la página de error.'],
        'RUTA_TRAVERSAL' => ['CWE-22',
            'Un atacante puede leer, sobrescribir o borrar ficheros fuera del directorio previsto.',
            "readfile('/datos/informes/' . \$_GET['fichero']);",
            "\$base = realpath('/datos/informes');\n\$ruta = realpath(\$base . '/' . \$_GET['fichero']);\nif (\$ruta === false || !str_starts_with(\$ruta, \$base . '/')) {\n    http_response_code(404);\n    exit;\n}\nreadfile(\$ruta);",
            'Solicita un fichero con «../»: debe responder 404.'],
        'SSRF' => ['CWE-918',
            'El servidor puede ser usado para acceder a servicios internos o a los metadatos de la nube.',
            "file_get_contents(\$_GET['url']);",
            "\$destinos = ['clima' => 'https://api.ejemplo.com/clima'];\n\$url = \$destinos[\$_GET['servicio'] ?? ''] ?? throw new InvalidArgumentException('Destino no válido');\nfile_get_contents(\$url);",
            'Indica una dirección interna como http://127.0.0.1: debe rechazarse.'],
        'REDIRECCION_ABIERTA' => ['CWE-601',
            'Un enlace a tu dominio puede llevar a una página fraudulenta.',
            "header('Location: ' . \$_GET['volver']);",
            "\$rutas = ['panel' => '/panel', 'perfil' => '/perfil'];\nheader('Location: ' . (\$rutas[\$_GET['volver'] ?? ''] ?? '/'));",
            'Envía una URL externa en el parámetro: debe redirigir a una página propia.'],
        'XSS_SALIDA' => ['CWE-79',
            'Un atacante puede ejecutar JavaScript en el navegador de otros usuarios y actuar en su nombre.',
            "echo \$_GET['nombre'];",
            "echo htmlspecialchars(\$_GET['nombre'], ENT_QUOTES, 'UTF-8');",
            'Envía «<b>prueba</b>»: debe verse el texto literal, no en negrita.'],
        'XSS_BLADE' => ['CWE-79',
            'El contenido se imprime sin escapar; si lo controla un usuario, puede ejecutar JavaScript en otros navegadores.',
            '{!! $comentario !!}',
            '{{ $comentario }}',
            'Guarda «<b>prueba</b>» en el campo: debe verse el texto literal.'],
        'ASIGNACION_MASIVA' => ['CWE-915',
            'Un usuario puede modificar campos que el formulario no muestra, como su rol.',
            '$usuario->update($request->all());',
            "\$usuario->update(\$request->safe()->only(['nombre', 'telefono']));",
            'Añade un campo sensible a la petición: no debe guardarse.'],
        'SECRETO_EN_CODIGO' => ['CWE-798',
            'Cualquiera con acceso al código o a su historial obtiene la credencial.',
            "'password' => 'valor-escrito-en-el-codigo',",
            "'password' => env('DB_PASSWORD'),",
            'Rota la credencial. Borrarla del código no la elimina del historial de Git.'],
        'CRIPTOGRAFIA_DEBIL' => ['CWE-327',
            'Las contraseñas o los tokens pueden adivinarse o recuperarse con poco esfuerzo.',
            "\$hash = md5(\$password);\n\$token = uniqid();",
            "\$hash = password_hash(\$password, PASSWORD_DEFAULT);\n\$token = bin2hex(random_bytes(32));",
            'Comprueba que los usuarios existentes migran al nuevo hash al iniciar sesión.'],
        'DEPURACION_OLVIDADA' => ['CWE-489',
            'La salida de depuración puede mostrar datos internos a los visitantes.',
            'var_dump($usuario);',
            "\$logger->debug('Usuario cargado', ['id' => \$usuario->id]);",
            'Recorre la pantalla afectada y confirma que no aparece información interna.'],
        'CONFIG_LARAVEL' => ['CWE-16',
            'Una configuración débil puede mostrar errores internos o desactivar protecciones del framework.',
            "APP_ENV=production\nAPP_DEBUG=true",
            "APP_ENV=production\nAPP_DEBUG=false",
            'En el servidor, revisa los valores efectivos con: php artisan about'],
        'CONFIG_CAKEPHP' => ['CWE-16',
            'Una configuración débil puede mostrar errores internos o desactivar protecciones del framework.',
            "'debug' => true,",
            "'debug' => filter_var(env('DEBUG', false), FILTER_VALIDATE_BOOLEAN),",
            'Provoca un error en preproducción: no debe mostrar trazas ni consultas.'],
        'SEGURIDAD_IDENTIDAD' => ['CWE-287',
            'Un fallo en la autenticación o en la gestión de credenciales puede permitir suplantar usuarios.',
            "ldap_search(\$ldap, \$base, '(uid=' . \$usuario . ')');",
            "\$usuario = ldap_escape(\$usuario, '', LDAP_ESCAPE_FILTER);\nldap_search(\$ldap, \$base, '(uid=' . \$usuario . ')');",
            'Prueba el inicio de sesión con «*» como usuario: debe fallar.'],
        'CONTROL_ACCESO_LARAVEL' => ['CWE-639',
            'Un usuario puede consultar o modificar datos de otro cambiando un identificador.',
            '$registro = Registro::findOrFail($id);',
            "\$registro = Registro::findOrFail(\$id);\n\$this->authorize('update', \$registro);",
            'Con un usuario sin permisos, solicita el registro de otro: debe responder 403.'],
        'CONTROL_ACCESO_CAKE' => ['CWE-639',
            'Un usuario puede consultar o modificar datos de otro cambiando un identificador.',
            '$registro = $this->Registros->get($id);',
            "\$registro = \$this->Registros->get(\$id);\n\$this->Authorization->authorize(\$registro);",
            'Con un usuario sin permisos, solicita el registro de otro: debe rechazarse.'],
        'EXPOSICION_PUBLICA' => ['CWE-552',
            'Cualquiera que conozca la dirección puede descargar el fichero.',
            'public/copia.sql',
            'Guarda copias, claves y registros fuera del directorio público.',
            'Solicita la dirección del fichero en el servidor: debe responder 404.'],
        'DEPENDENCIA_VULNERABLE' => ['CWE-1395',
            'El fallo es público: existen detalles, y a veces herramientas, para aprovecharlo.',
            '',
            "composer update proveedor/paquete --with-dependencies\ncomposer audit",
            'Ejecuta composer audit y las pruebas de la aplicación después de actualizar.'],
    ];

    private const SQL_LARAVEL = [
        'User::whereRaw("email = \'" . $request->email . "\'")->get();',
        "User::where('email', \$request->input('email'))->get();\n\n// Si necesitas SQL literal, usa parámetros:\nUser::whereRaw('email = ?', [\$request->input('email')])->get();",
    ];

    private const SQL_CAKE = [
        '$this->Users->find()->where("email = \'" . $this->request->getQuery(\'email\') . "\'");',
        "\$this->Users->find()->where(['email' => \$this->request->getQuery('email')]);\n\n// Las claves deben ser siempre fijas; el dato va solo como valor.",
    ];

    /** @return array{cwe:string,riesgo:string,inseguro:string,seguro:string,comprobacion:string} */
    public static function para(string $regla, TipoFramework $framework): array
    {
        [$cwe, $riesgo, $inseguro, $seguro, $comprobacion] = self::REGLAS[$regla] ?? ['', '', '', '', ''];
        if ($regla === 'SQL_INYECCION') {
            [$inseguro, $seguro] = match ($framework) {
                TipoFramework::LARAVEL => self::SQL_LARAVEL,
                TipoFramework::CAKEPHP => self::SQL_CAKE,
                default => [$inseguro, $seguro],
            };
        }
        return compact('cwe', 'riesgo', 'inseguro', 'seguro', 'comprobacion');
    }
}
