<?php
namespace App\Controller;

use Cake\Datasource\ConnectionManager;

class UsersController extends AppController
{
    public function index()
    {
        $q = $this->request->getQuery('q');
        $users = $this->Users->find()->where(["nombre LIKE '%$q%'"]);                     // SQLi crítica
        $users2 = $this->Users->find()->where(['nombre LIKE' => "%$q%"]);                 // seguro (valor enlazado)
        $campo = $this->request->getQuery('campo');
        $users3 = $this->Users->find()->where([$campo . ' =' => 1]);                       // SQLi en clave
        $users4 = $this->Users->find()->order($this->request->getQuery('sort'));           // SQLi en order
        $conn = ConnectionManager::get('default');
        $conn->execute('SELECT * FROM users WHERE id = ' . $q);                            // SQLi crítica
        $conn->execute('SELECT * FROM users WHERE id = ?', [$q]);                          // seguro
        $this->set(compact('users', 'q'));
    }

    public function filtrar()
    {
        $query = $this->request->getQuery();
        $conditions = [];
        $conditions['Users.role_id'] = $query['role_id'];
        $conditions['Users.fecha <= '] = $query['fecha'] . ' 23:59:59';
        $a = $this->Users->find()->where($conditions);                                       // seguro (claves fijas)
        $b = $this->Users->find()->where(!empty($conditions) ? $conditions : ['id IS' => null]); // seguro (ternaria)
        $c = $this->Users->find()->where($query);                                            // claves del usuario
        $otras = [];
        $otras[$query['campo']] = 1;
        $d = $this->Users->find()->where($otras);                                            // clave dinámica del usuario
        return $this->redirect(['action' => 'view', $query['id']]);                          // seguro (ruta interna)
    }

    public function borrarDirectorio($path)
    {
        rmdir($path);                                                                         // acción pública con parámetro de URL
    }

    public function asignacionMasivaPorAlias()
    {
        $datos = $this->request->getData();
        $entidad = $this->Users->newEntity($datos);                                           // mass assignment vía variable
        $entidad->set($datos, ['guard' => false]);                                            // mass assignment con guard=false
        $entidad->set(['nombre' => 'valor interno'], ['guard' => false]);                     // seguro: datos internos
    }

    public function view($id = null)
    {
        $user = $this->Users->find('all', ['conditions' => ["Users.id = $id"]])->first(); // SQLi crítica (param URL)
        $this->set(compact('user'));
    }

    public function edit($id = null)
    {
        $user = $this->Users->get($id);
        $user = $this->Users->patchEntity($user, $this->request->getData());               // mass assignment (baja)
        $user = $this->Users->patchEntity($user, $this->request->getData(), ['fields' => ['nombre']]); // seguro
        system('convert ' . $this->request->getData('fichero') . ' out.png');              // RCE
        return $this->redirect($this->request->getQuery('redirect'));                       // redirección abierta
    }
}
