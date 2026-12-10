<?php
class DatabaseSeeder
{
    public function run()
    {
        User::create(['role_id' => 1, 'password' => bcrypt('known-password'), 'pin' => '0000']);
    }
}
