<?php
class WebController extends AppController
{
    public function beforeFilter($event)
    {
        $actions = ['index', 'getLastRegistry'];
        $this->Auth->allow($actions);
    }

    public function index()
    {
        if ($this->request->is('post')) {
            $actividad_data = $this->request->getData();
            $user = $this->Users->findByPin($actividad_data['pin'])->first();
            $actividad_data['user_id'] = $user->id;
            $actividad_data['fecha'] = new FrozenTime();
            $actividad_data['salida'] = 0;
            $actividad_data['error'] = 0;
            $actividad_data['oficina'] = 0;
            $actividadConsulta = $this->Fichajes->newEmptyEntity();
            $actividadConsulta = $this->Fichajes->patchEntity($actividadConsulta, $actividad_data);
            $actividadConsulta->id_original = 123;
            $this->Fichajes->save($actividadConsulta);
        }
    }
}
