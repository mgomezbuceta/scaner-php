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
