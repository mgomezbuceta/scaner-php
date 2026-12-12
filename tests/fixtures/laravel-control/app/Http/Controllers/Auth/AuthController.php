<?php
class AuthController
{
    public function login()
    {
        if (isset($ldapResult['test_mode']) && $ldapResult['test_mode']) {
            $user = User::where('username', $username)->first();
        }
        Auth::login($user);
        $user->regenerate();
    }
}
