<h1><?= __('Usuarios') ?></h1>
<p><?= $q ?></p>
<p><?= h($q) ?></p>
<p><?= $this->request->getQuery('q') ?></p>
<?= $this->Html->link('Inicio', '/') ?>
<?php foreach ($users as $user): ?>
<td><?= $user->nombre ?></td>
<td><?= h($user->email) ?></td>
<td><?= $this->Number->format($user->id) ?></td>
<?php endforeach; ?>
<script>var c = '<?= $this->request->getParam('controller') ?>';</script>
