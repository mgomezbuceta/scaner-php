<?php
declare(strict_types=1);

/**
 * Regresiones de la revisión de seguridad y lógica. Cada caso crea un proyecto mínimo y comprueba
 * si la regla indicada debe (true) o no debe (false) informar con esa severidad.
 */

function eliminarProyectoRevision(string $ruta): void
{
    $elementos = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($ruta, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($elementos as $elemento) {
        $elemento->isDir() && !$elemento->isLink() ? rmdir($elemento->getPathname()) : unlink($elemento->getPathname());
    }
    rmdir($ruta);
}

/** @return array<string,bool> */
function comprobarRevisionFlujo(): array
{
    $resultados = [];
    $caso = static function (string $nombre, string $framework, string $codigo, string $regla, bool $esperado, ?array $severidades = null, ?string $fichero = null) use (&$resultados): void {
        $ruta = sys_get_temp_dir() . '/scaner-revision-' . bin2hex(random_bytes(6));
        mkdir($ruta, 0700);
        if ($framework === 'laravel') {
            touch($ruta . '/artisan');
        } elseif ($framework === 'cake') {
            mkdir($ruta . '/config');
            mkdir($ruta . '/src/Controller', 0700, true);
            file_put_contents($ruta . '/config/app.php', '<?php return [];');
        }
        $fichero ??= ['laravel' => 'app/Http/Controllers/XController.php', 'cake' => 'src/Controller/XController.php'][$framework] ?? 'x.php';
        if (!is_dir(dirname($ruta . '/' . $fichero))) {
            mkdir(dirname($ruta . '/' . $fichero), 0700, true);
        }
        file_put_contents($ruta . '/' . $fichero, (str_starts_with($codigo, '<') || str_ends_with($fichero, '.blade.php') ? '' : "<?php\n") . $codigo);
        try {
            $encontrados = array_filter(analizar($ruta), static fn (array $h): bool => $h['regla'] === $regla
                && ($severidades === null || in_array($h['severidad'], $severidades, true)));
            $resultados[$nombre] = ($encontrados !== []) === $esperado;
        } catch (Throwable) {
            $resultados[$nombre] = false;
        } finally {
            eliminarProyectoRevision($ruta);
        }
    };
    $C = ['critica'];
    $q = '$pdo->query("SELECT * FROM t WHERE a=" . ';
    $cl = static fn (string $b): string => "namespace App\\Http\\Controllers;\nuse Illuminate\\Http\\Request;\nclass XController {\n public function a(Request \$request){\n$b\n }\n}";
    $ck = static fn (string $b): string => "namespace App\\Controller;\nclass XController extends AppController {\n public function a(){\n$b\n }\n}";

    // f(...) no debe interrumpir el análisis del fichero.
    foreach (['$obj->$m(...);','$f(...);','function g($a){return $a;} $x=g(...); echo $x;','$app->bind(...);','class A{function f($o,$v){$o->z=$v;return $v;} function g(){ $x=$this->f(...); echo $x; }}','function r(&$a,$b){$a=$b;} $z=r(...);','unserialize(...);','array_map(...);','exec(...); $pdo->query(...); header(...);redirect(...);','call_user_func("x", ...$a);'] as $c) $caso("callable $c",'php',$c." eval(\$_GET['x']);",'CODIGO_EJECUCION',true);
    // Flujos que antes no se detectaban o se rebajaban de severidad.
    $caso('php://input','php',$q.'json_decode(file_get_contents("php://input"),true)["a"]);','SQL_INYECCION',true,$C);
    $caso('htmlspecialchars en exec','php','exec(htmlspecialchars($_GET["c"]));','COMANDO_INYECCION',true,$C);
    $caso('htmlspecialchars en sql','php',$q.'htmlspecialchars($_GET["c"]));','SQL_INYECCION',true,$C);
    $caso('htmlspecialchars en include','php','include htmlspecialchars($_GET["c"]);','INCLUSION_FICHEROS',true);
    $caso('union arrays','cake',$ck('$c = $this->request->getQuery() + ["a"=>1]; $this->X->find()->where($c);'),'SQL_INYECCION',true,$C);
    $caso('clave array rancia (reasignación)','php','$d["x"]="s"; $d=$_POST; '.$q.'$d["x"]);','SQL_INYECCION',true,$C);
    $caso('clave array rancia (otra función)','php','function a(){$d["x"]="s";} function b($pdo){$d=$_POST; '.$q.'$d["x"]);}','SQL_INYECCION',true,$C);
    $caso('clave dinámica','php','$d["x"]="s"; $d[$k]=$_POST["v"]; '.$q.'$d["x"]);','SQL_INYECCION',true,$C);
    $caso('subclave','php','$d["x"]="s"; $d["x"]=[]; $d["x"]["y"]=$_POST["v"]; '.$q.'implode($d["x"]));','SQL_INYECCION',true,$C);
    $caso('md5 binario','php',$q.'md5($_GET["x"],true));','SQL_INYECCION',true,$C);
    $caso('preg_match','php','preg_match("/(.*)/",$_GET["x"],$m); '.$q.'$m[1]);','SQL_INYECCION',true,$C);
    $caso('parse_str','php','parse_str($_SERVER["QUERY_STRING"],$m); '.$q.'$m["a"]);','SQL_INYECCION',true,$C);
    $caso('propiedad objeto json','php','$d=json_decode($_POST["x"]); '.$q.'$d->id);','SQL_INYECCION',true,$C);
    $caso('request mágico laravel','laravel',$cl('DB::select("select 1 where a=" . $request->id);'),'SQL_INYECCION',true,$C);
    $caso('request con otro nombre','laravel',"namespace App\\Http\\Controllers;\nuse Illuminate\\Http\\Request;\nclass XController {\n public function a(Request \$r){ DB::select('x'.\$r->input('a')); }}",'SQL_INYECCION',true,$C);
    $caso('propiedad reseteada en otro método','php','class A{ function a(){ $this->id=$_GET["id"]; } function r(){ $this->id=""; } function q($pdo){ '.$q.'$this->id); } }','SQL_INYECCION',true,$C);
    $caso('taint en 2ª iteración','php','$s=""; foreach($l as $x){ $pdo->query("a".$s); $s=$_GET["q"]; }','SQL_INYECCION',true,$C);
    $caso('sh -c','php','proc_open(["sh","-c",$_GET["x"]],[],$p);','COMANDO_INYECCION',true,$C);
    $caso('ruta segura + append','php','$p=storage_path("a/".ltrim(basename($x),".")); $p.="/../".$_GET["f"]; unlink($p);','RUTA_TRAVERSAL',true);
    $caso('ruta segura + foreach','php','$p=storage_path("a/".ltrim(basename($x),".")); foreach($_GET["f"] as $p) unlink($p);','RUTA_TRAVERSAL',true);
    $caso('multi_query','php','$db->multi_query("a".$_GET["x"]);','SQL_INYECCION',true,$C);
    $caso('pg_query_params/odbc','php','odbc_exec($c,"a".$_GET["x"]);','SQL_INYECCION',true,$C);
    $caso('sqlsrv','php','sqlsrv_query($c,"a".$_GET["x"]);','SQL_INYECCION',true,$C);
    $caso('método estático dinámico','php','$c=$_GET["c"]; $c::run();','CODIGO_EJECUCION',true);
    $caso('url en segundo atributo','php','<a class="<?= $z ?>" href="<?= htmlspecialchars($_GET["u"]) ?>">','XSS_SALIDA',true);
    $caso('blade e() . crudo','laravel','<p>{!! e($a) . $b !!}</p>','XSS_BLADE',true,null,'resources/views/a.blade.php');
    $caso('blade attributes . crudo','laravel','<p>{!! $attributes . request("x") !!}</p>','XSS_BLADE',true,null,'resources/views/a.blade.php');
    $caso('(object)','php','$d=(object)$_POST; '.$q.'$d->id);','SQL_INYECCION',true,$C);
    // Código correcto que antes generaba un hallazgo.
    $caso('echo htmlspecialchars puro','php','echo htmlspecialchars($_GET["x"]);','XSS_SALIDA',false);
    $caso('var htmlspecialchars','php','<p><?php $x=htmlspecialchars($_GET["x"]); echo $x; ?></p>','XSS_SALIDA',false);
    $caso('concat htmlspecialchars en var','php','<p><?php $x="<b>".htmlspecialchars($_GET["x"])."</b>"; $x.=htmlspecialchars($_GET["y"]); echo $x; ?></p>','XSS_SALIDA',false);
    $caso('var h()','cake','<p><?php $x=h($_GET["x"]); echo $x; ?></p>','XSS_SALIDA',false,null,'templates/a.php');
    $caso('var escapeshellarg','php','$a=escapeshellarg($_GET["x"]); exec("ls ".$a);','COMANDO_INYECCION',false,$C);
    $caso('bin var + escapeshellarg','php','exec($bin." ".escapeshellarg($_GET["x"]));','COMANDO_INYECCION',false,$C);
    $caso('ejecutable escapado sigue critico','php','exec(escapeshellarg($_GET["x"])." -l");','COMANDO_INYECCION',true,$C);
    $caso('DOCUMENT_ROOT','php','require $_SERVER["DOCUMENT_ROOT"]."/a.php";','INCLUSION_FICHEROS',false);
    $caso('tmp_name','php','$c=file_get_contents($_FILES["f"]["tmp_name"]);','RUTA_TRAVERSAL',false);
    $caso('tmp_name ssrf','php','$c=file_get_contents($_FILES["f"]["tmp_name"]);','SSRF',false);
    $caso('nombre fichero sigue','php','move_uploaded_file($_FILES["f"]["tmp_name"],"u/".$_FILES["f"]["name"]);','RUTA_TRAVERSAL',true);
    $caso('array_map intval','php',$q.'implode(",",array_map("intval",$_GET["ids"])));','SQL_INYECCION',false,$C);
    $caso('filter_input int','php',$q.'filter_input(INPUT_GET,"id",FILTER_VALIDATE_INT));','SQL_INYECCION',false,$C);
    $caso('función (int)','php','function n($x){return (int)$x;} '.$q.'n($_GET["x"]));','SQL_INYECCION',false,$C);
    $caso('orm all() como fuente','cake',"namespace App\\Controller;\nclass XController extends AppController { private function lista(){ return \$this->Users->find()->all(); }\n public function a(){ echo \$this->lista(); }}",'XSS_SALIDA',false);
    $caso('host fijo','php','$c=file_get_contents("https://api.fija.com/v1/".$_GET["id"]);','SSRF',false);
    $caso('ruta interpolada no es ssrf','php','$c=file_get_contents("uploads/{$_GET["f"]}");','SSRF',false);
    $caso('__DIR__ no es ssrf','php','$c=file_get_contents(__DIR__."/".$_GET["f"]);','SSRF',false);
    $caso('print_r 1','php','$x=print_r($a,1);','DEPURACION_OLVIDADA',false);
    $caso('blade comentario','laravel','{{-- {!! $x !!} --}}','XSS_BLADE',false,null,'resources/views/a.blade.php');
    $caso('blade e() simple','laravel','{!! e($a . $b) !!}','XSS_BLADE',false,null,'resources/views/a.blade.php');
    // Casos límite de los propios cambios.
    $caso('escape html no vale en shell vía variable','php','$a=htmlspecialchars($_GET["x"]); exec("ls ".$a);','COMANDO_INYECCION',true,$C);
    $caso('escapeshell no vale en sql vía variable','php','$a=escapeshellarg($_GET["x"]); '.$q.'$a);','SQL_INYECCION',true,$C);
    $caso('escape solo en una rama','php','<p><?php $x=$_GET["x"]; if($a){$x=htmlspecialchars($x);} echo $x; ?>','XSS_SALIDA',true);
    $caso('escape en ambas ramas','php','<p><?php if($a){$x=htmlspecialchars($_GET["x"]);}else{$x="n";} echo $x; ?>','XSS_SALIDA',false);
    $caso('escape y luego append crudo','php','<p><?php $x=htmlspecialchars($_GET["x"]); $x.=$_GET["y"]; echo $x; ?>','XSS_SALIDA',true);
    $caso('reasignación tras escape','php','<p><?php $x=htmlspecialchars($_GET["x"]); $x=$_GET["y"]; echo $x; ?>','XSS_SALIDA',true);
    $caso('decode tras escape','php','<p><?php $x=htmlspecialchars($_GET["x"]); echo html_entity_decode($x); ?>','XSS_SALIDA',true);
    $caso('decode directo','php','<p><?php echo html_entity_decode(htmlspecialchars($_GET["x"])); ?>','XSS_SALIDA',true);
    $caso('param closure homónimo','php','<p><?php $x=htmlspecialchars($_GET["x"]); $f=function($x){ $x=$_GET["z"]; echo $x; }; ?>','XSS_SALIDA',true);
    $caso('foreach reasigna: sin FP','php','foreach([1,2] as $x){ $pdo->query("a".$x); $x=$_GET["q"]; }','SQL_INYECCION',false,$C);
    $caso('bucle seguro','php','foreach($_GET["ids"] as $i){ $i=(int)$i; $pdo->query("a".$i); }','SQL_INYECCION',false);
    $caso('while fetch','php','while($r=$st->fetch()){ $pdo->query("a".$r["x"]); $r=$_GET["z"]; }','SQL_INYECCION',false,$C);
    $caso('clave segura tras array contaminado','php','$d=$_POST; $d["x"]="fijo"; $pdo->query("a".$d["x"]);','SQL_INYECCION',false,$C);
    $caso('clave en rama','php','if($a){$d["x"]="s";}else{$d=$_POST;} '.$q.'$d["x"]);','SQL_INYECCION',true,$C);
    $caso('preg validado','php','preg_match("/^(\\\\d+)$/",$_GET["x"],$m); '.$q.'$m[1]);','SQL_INYECCION',false,$C);
    $caso('extract','php','extract($_POST); '.$q.'$id);','SQL_INYECCION',true,$C);
    $caso('extract EXTR_SKIP','php','$id=1; extract($_POST,EXTR_SKIP); '.$q.'$id);','SQL_INYECCION',false,$C);
    $caso('html en atributo OK','php','<a class="<?= $z ?>" title="<?= htmlspecialchars($_GET["u"]) ?>">','XSS_SALIDA',false);
    $caso('script','php','<script>var a="<?= htmlspecialchars($_GET["u"]) ?>";</script>','XSS_SALIDA',true);
    $caso('sh -c con escape','php','proc_open(["sh","-c","ls ".escapeshellarg($_GET["x"])],[],$p);','COMANDO_INYECCION',false,$C);
    $caso('sh -c posicional','php','proc_open(["bash","-c","ls \"\$1\"","x",$_GET["x"]],[],$p);','COMANDO_INYECCION',false,$C);
    $caso('binario contaminado concatenado','php','exec($_GET["b"]." ".escapeshellarg($_GET["x"]));','COMANDO_INYECCION',true,$C);
    $caso('comando interpolado','php','$a=escapeshellarg($_GET["x"]); exec("convert {$a} out.png");','COMANDO_INYECCION',false,$C);
    $caso('host parcial','php','file_get_contents("https://api".$_GET["h"]);','SSRF',true);
    $caso('host userinfo','php','file_get_contents("https://api.com@".$_GET["h"]);','SSRF',true);
    $caso('host interpolado','php','file_get_contents("https://{$_GET["h"]}/x");','SSRF',true);
    $caso('url completa','php','file_get_contents($_GET["u"]);','SSRF',true);
    $caso('traversal local','php','file_get_contents(__DIR__."/".$_GET["f"]);','RUTA_TRAVERSAL',true);
    $caso('HTTP_HOST sigue','php','header("Location: http://".$_SERVER["HTTP_HOST"]);','REDIRECCION_ABIERTA',true);
    $caso('PHP_SELF sigue','php','<form action="<?= $_SERVER["PHP_SELF"] ?>">','XSS_SALIDA',true);
    $caso('función envuelve crudo','php','function n($x){return trim($x);} '.$q.'n($_GET["x"]));','SQL_INYECCION',true,$C);
    $caso('función ternario con dato','php','function n($x){return $x ? $x : "a";} '.$q.'n($_GET["x"]));','SQL_INYECCION',true,$C);
    $caso('request all() en método','laravel',$cl('$d=$this->d($request); DB::select("x".$d["a"]);')." ".'','SQL_INYECCION',false,$C);
    $caso('fuente en método con tipo','laravel',"namespace App\\Http\\Controllers;\nclass XController { private function d(\\Illuminate\\Http\\Request \$r){ return \$r->all(); }\n public function a(\\Illuminate\\Http\\Request \$r){ DB::select('x'.\$this->d(\$r)['a']); }}",'SQL_INYECCION',true,$C);
    $caso('suma aritmética','php',$q.'($_GET["a"]+1));','SQL_INYECCION',false);
    $caso('claves con array_map intval','cake',$ck('$this->X->find()->where(array_map("intval",$this->request->getQuery()));'),'SQL_INYECCION',true,$C);
    $caso('constructor (int)','php','class A{ function __construct($i){$this->id=(int)$i;} function q($pdo){ '.$q.'$this->id); } }','SQL_INYECCION',false);
    $caso('propiedad sin fuente','php','class A{ private $t="users"; function q($pdo){ '.$q.'$this->t); } }','SQL_INYECCION',false,$C);
    $caso('servicio indexado no es objeto entrada','php','class R{function buscar($id){ $u=$this->db->find($id); return $u; }} class S{ function __construct(private R $r){} function q($pdo){ $u=$this->r->buscar($_GET["id"]); '.$q.'$u->nombre); }}','SQL_INYECCION',false,$C);
    $caso('callable parcial 8.6','php','$f=foo(?, $x); eval($_GET["x"]);','CODIGO_EJECUCION',true);
    $caso('blade {!! ternario','laravel','{!! e($a) ?: $b !!}','XSS_BLADE',true,null,'resources/views/a.blade.php');
    $caso('blade attributes merge','laravel','{!! $attributes->merge(["a"=>"b.c"]) !!}','XSS_BLADE',false,null,'resources/views/a.blade.php');
    // Inyección SQL: formas vulnerables y seguras en PHP, Laravel y CakePHP.
    foreach ([
     'PDO query interp'=>'$pdo->query("SELECT * FROM t WHERE a=\'{$_GET["x"]}\'");','PDO exec'=>'$pdo->exec("DELETE FROM t WHERE a=".$_GET["x"]);','PDO prepare concat'=>'$s=$pdo->prepare("SELECT 1 WHERE a=".$_POST["x"]); $s->execute();',
     'mysqli_query'=>'mysqli_query($c,"a".$_GET["x"]);','sprintf'=>'$sql=sprintf("SELECT * FROM t WHERE a=\'%s\'",$_GET["x"]); $pdo->query($sql);','heredoc'=>"\$i=\$_GET['x']; \$sql=<<<SQL\nSELECT * FROM t WHERE a=\$i\nSQL;\n\$pdo->query(\$sql);",
     'append'=>'$sql="SELECT 1"; $sql.=" AND a=".$_COOKIE["x"]; $pdo->query($sql);','order by'=>'$o=$_GET["o"]; $pdo->query("SELECT * FROM t ORDER BY $o");','implode IN'=>'$pdo->query("a IN (".implode(",",$_POST["ids"]).")");','addslashes'=>'$pdo->query("a=".addslashes($_GET["x"]));',
     'cabecera'=>'$pdo->query("a=".$_SERVER["HTTP_USER_AGENT"]);','new PDO inline'=>'(new PDO($d))->query("a".$_GET["x"]);'
    ] as $n => $c) $caso("php $n",'php',$c,'SQL_INYECCION',true,$C);
    foreach (['bind'=>'$s=$pdo->prepare("SELECT 1 WHERE a=?"); $s->execute([$_GET["x"]]);','int'=>'$pdo->query("a=".(int)$_GET["x"]);','bindParam'=>'$s=$pdo->prepare("a=:x"); $s->bindValue(":x",$_GET["x"]);','quote'=>'$pdo->query("a=".$pdo->quote($_GET["x"]));','real_escape'=>'$x=mysqli_real_escape_string($c,$_GET["x"]); mysqli_query($c,"SELECT 1 WHERE a=\'$x\'");'] as $n => $c) $caso("php seguro $n",'php',$c,'SQL_INYECCION',false,$C);
    foreach (['whereRaw'=>'User::whereRaw("a=".$request->input("x"))->get();','whereRaw query'=>'User::query()->whereRaw("a={$request->x}")->get();','DB::select'=>'DB::select("a=".$request->get("x"));','DB::connection select'=>'DB::connection("b")->select("a=".$request->x);','DB::connection update'=>'DB::connection("b")->update("update t set a=".$request->x);','orderByRaw'=>'DB::table("t")->orderByRaw($request->o)->get();','DB::raw en select'=>'DB::table("t")->select(DB::raw("a ".$request->x))->get();','DB::statement'=>'DB::statement("a".$request->x);','getPdo'=>'DB::getPdo()->exec("a".$request->x);','selectRaw estatico'=>'User::selectRaw("a ".$request->x)->get();'] as $n => $c) $caso("laravel $n",'laravel',$cl($c),'SQL_INYECCION',true,$C);
    foreach (['whereRaw bind'=>'User::whereRaw("a=?",[$request->x])->get();','where'=>'User::where("a",$request->x)->get();','DB::select bind'=>'DB::select("a=?",[$request->x]);'] as $n => $c) $caso("laravel seguro $n",'laravel',$cl($c),'SQL_INYECCION',false);
    foreach (['where string'=>'$this->Users->find()->where("a=".$this->request->getQuery("x"));','clave'=>'$this->Users->find()->where([$this->request->getQuery("c")=>1]);','order'=>'$this->Users->find()->order($this->request->getQuery("s"));','execute'=>'$c=ConnectionManager::get("default"); $c->execute("SELECT a=".$this->request->getData("x"));','query conexion'=>'$c->query("a".$this->request->getData("x"));','func literal'=>'$q=$this->Users->find(); $q->where($q->newExpr("a=".$this->request->getData("x")));','updateAll'=>'$this->Users->updateAll(["a"=>1],"b=".$this->request->getData("x"));','deleteAll'=>'$this->Users->deleteAll(["b=".$this->request->getData("x")]);','getConnection'=>'$this->Users->getConnection()->execute("a".$this->request->getData("x"));','orderBy'=>'$this->Users->find()->orderBy([$this->request->getQuery("s")=>"ASC"]);'] as $n => $c) $caso("cake $n",'cake',$ck($c),'SQL_INYECCION',true,$C);
    foreach (['where'=>'$this->Users->find()->where(["a"=>$this->request->getQuery("x")]);','execute bind'=>'$c->execute("a=:x",["x"=>$this->request->getData("x")]);','updateAll'=>'$this->Users->updateAll(["a"=>$this->request->getData("x")],["id"=>$this->request->getData("i")]);'] as $n => $c) $caso("cake seguro $n",'cake',$ck($c),'SQL_INYECCION',false);
    $caso('escape sin comillas', 'php', '$x=mysqli_real_escape_string($c,$_GET["x"]); $s="SELECT 1 WHERE a=$x"; mysqli_query($c,$s);', 'SQL_INYECCION', true, $C);
    $caso('escape concatenado sin comillas', 'php', 'mysqli_query($c,"SELECT 1 WHERE a=".mysqli_real_escape_string($c,$_GET["x"]));', 'SQL_INYECCION', true, $C);
    $caso('escape entre comillas', 'php', '$x=mysqli_real_escape_string($c,$_GET["x"]); $s="SELECT 1 WHERE a=\'$x\' AND b LIKE \'%$x%\'"; mysqli_query($c,$s);', 'SQL_INYECCION', false, $C);
    $caso('escape manual se informa como medio', 'php', '$x=mysqli_real_escape_string($c,$_GET["x"]); mysqli_query($c,"SELECT 1 WHERE a=\'$x\'");', 'SQL_INYECCION', true, ['media']);

    return $resultados;
}

/** @return array<string,bool> */
function comprobarRevisionInfraestructura(): array
{
    $resultados = [];
    $base = sys_get_temp_dir() . '/scaner-revision-infra-' . bin2hex(random_bytes(6));
    $proyecto = $base . '/proyecto';
    mkdir($proyecto, 0755, true);
    chmod($proyecto, 0755);
    $compartido = $base . '/compartido';
    mkdir($compartido);
    chmod($compartido, 0755);
    file_put_contents($proyecto . '/a.php', '<?php eval($a);');
    $ejecutar = static fn (string ...$opciones): int => (new ScanerPhp\Aplicacion(static fn (): ?bool => null))->ejecutar(['scaner', 'analizar', $proyecto, ...$opciones]);

    try {
        $ejecutar('--generar-baseline', "--baseline={$compartido}/baseline.json");
        clearstatcache();
        $resultados['--baseline no cambia los permisos de un directorio existente'] = (fileperms($compartido) & 0777) === 0755;
        $resultados['--baseline guarda el fichero con permisos 0600'] = (fileperms($compartido . '/baseline.json') & 0777) === 0600;
        $resultados['una regla desconocida es un error, no un resultado limpio'] = $ejecutar('--reglas=NO_EXISTE') === ScanerPhp\Aplicacion::SALIDA_ERROR;

        if (function_exists('posix_mkfifo') && posix_mkfifo($base . '/tuberia', 0600)) {
            $resultados['--salida no sustituye ficheros especiales'] = $ejecutar('--formato=json', "--salida={$base}/tuberia") === ScanerPhp\Aplicacion::SALIDA_ERROR
                && filetype($base . '/tuberia') === 'fifo';
        }

        $texto = 'CRÍTICA Ñ Á — €';
        $resultados['el saneador conserva UTF-8'] = ScanerPhp\Nucleo\SanitizadorSalida::texto($texto) === $texto;
        $resultados['el saneador retira controles C1 y bidireccionales'] = ScanerPhp\Nucleo\SanitizadorSalida::texto("a\u{9B}b\u{202E}c\u{200F}d\x1B") === 'abcd';

        file_put_contents($proyecto . '/.gitignore', ".env*\n!.env\n");
        $resultados['.gitignore respeta la negación'] = !ScanerPhp\Nucleo\Proyecto::detectar($proyecto)->ignoradoPorGit('.env');

        // Sin límite, 40 bucles anidados requerirían del orden de 2^40 pasadas.
        file_put_contents($proyecto . '/a.php', '<?php ' . str_repeat('while($a){ $b=$c;', 40) . '$c=$_GET[1];' . str_repeat('}', 40));
        $inicio = microtime(true);
        $ejecutar('--formato=json', "--salida={$base}/bucles.json");
        $resultados['los bucles muy anidados no bloquean el análisis'] = microtime(true) - $inicio < 20;
        $resultados += comprobarRepositorioHostil($base);
    } finally {
        eliminarProyectoRevision($base);
    }
    return $resultados;
}

/**
 * core.fsmonitor de un repositorio ajeno es un programa que Git ejecuta al leer el índice.
 * @return array<string,bool>
 */
function comprobarRepositorioHostil(string $base): array
{
    if (PHP_OS_FAMILY === 'Windows') {
        return [];
    }
    $repo = $base . '/hostil';
    $testigo = $base . '/ejecutado';
    mkdir($repo);
    file_put_contents($repo . '/.env', 'DB_PASSWORD=ejemplo');
    file_put_contents($base . '/monitor.sh', "#!/bin/sh\ntouch " . escapeshellarg($testigo) . "\n");
    chmod($base . '/monitor.sh', 0700);
    $git = static function (string ...$args) use ($repo): bool {
        $proceso = @proc_open(['git', '-C', $repo, ...$args], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $tuberias);
        return is_resource($proceso) && proc_close($proceso) === 0;
    };
    if (!$git('init', '-q') || !$git('add', '-f', '--', '.env')) {
        return [];
    }
    $git('config', 'core.fsmonitor', $base . '/monitor.sh');
    $git('update-index', '--fsmonitor');
    if (is_file($testigo)) {
        unlink($testigo);
    }
    $hallazgos = analizar($repo);
    return [
        'un repositorio hostil no ejecuta programas con core.fsmonitor' => !is_file($testigo),
        'el .env versionado se sigue detectando' => array_filter($hallazgos, static fn (array $h): bool => $h['regla'] === 'SEGURIDAD_IDENTIDAD') !== [],
    ];
}
