<?php
class ActividadController extends AppController
{
    public function beforeFilter($event)
    {
        $actions = ['getDataFichaje', 'getFichajesContiguos'];
        $this->Auth->allow($actions);
    }

    public function getDataFichaje()
    {
        return $this->Fichajes->get($this->request->getData('id'));
    }

    public function getFichajesContiguos($actividadId = null)
    {
        return $this->Fichajes->find()->where(['id' => $actividadId])->all();
    }


    public function correct($id = null)
    {
        $actividad_erronea = $this->Fichajes->get($id);
        if ($actividad_erronea->user_id != $this->Auth->user('id')) {
            return;
        }
        if ($this->request->is('put')) {
            $correcciones = $this->request->getData();
            $tipoCorreccion = $correcciones['tipo_correccion'];
            $cambios = $correcciones;
            if ($tipoCorreccion == 2) {
                $nueva = $this->Fichajes->newEntity($correcciones);
            }
            $this->Fichajes->aplicarCambio($actividad_erronea, $cambios);
        }
    }

    public function worked($userId = null)
    {
        if ($this->Auth->user('id') != $userId) {
            return;
        }
        if ($this->request->is('post')) {
            $filtrado = $this->request->getData();
            $conditions['user_id'] = $filtrado['user_id'];
        }
    }
}
