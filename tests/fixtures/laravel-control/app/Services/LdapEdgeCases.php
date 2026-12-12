<?php
class LdapEdgeCases
{
    public function multipleConnections($filter)
    {
        $secure = ldap_connect('secure.example.test', 636);
        ldap_start_tls($secure);
        $plain = ldap_connect('ldap.example.test', 389);
        ldap_bind($plain, 'cn=user', 'password');
        return ldap_search($plain, 'dc=example,dc=test', $filter);
    }

    public function rawParameter($filter)
    {
        $conn = ldap_connect('ldap.example.test', 636);
        return ldap_search($conn, 'dc=example,dc=test', $filter);
    }

    public function overwritten($username)
    {
        $escaped = ldap_escape($username, '', LDAP_ESCAPE_FILTER);
        $escaped = $username;
        $conn = ldap_connect('ldap.example.test', 636);
        return ldap_search($conn, 'dc=example,dc=test', "(uid={$escaped})");
    }

    public function incremental($username)
    {
        $filter = '(uid=';
        $filter .= $username;
        $conn = ldap_connect('ldap.example.test', 636);
        return ldap_search($conn, 'dc=example,dc=test', $filter);
    }

    public function objectProperty()
    {
        $filter = "(uid={$this->username})";
        $conn = ldap_connect('ldap.example.test', 636);
        return ldap_search($conn, 'dc=example,dc=test', $filter);
    }

    public function incrementalEscaped($username)
    {
        $filter = '(uid=';
        $escaped = ldap_escape($username, '', LDAP_ESCAPE_FILTER);
        $filter .= $escaped . ')';
        $conn = ldap_connect('ldap.example.test', 636);
        return ldap_search($conn, 'dc=example,dc=test', $filter); // seguro
    }

    public function tlsAfterBind()
    {
        $conn = ldap_connect('ldap.example.test', 389);
        ldap_bind($conn, 'cn=user', 'password');
        ldap_start_tls($conn);
    }

    public function defaultPort()
    {
        $conn = ldap_connect('ldap.example.test');
        ldap_bind($conn, 'cn=user', 'password');
    }

    public function correctlyEscaped($username)
    {
        $escaped = ldap_escape($username, '', LDAP_ESCAPE_FILTER);
        $filter = "(uid={$escaped})";
        $conn = ldap_connect('ldap.example.test', 636);
        return ldap_search($conn, 'dc=example,dc=test', $filter);
    }

    public function escapeWithWrongFlags($username)
    {
        $escaped = ldap_escape($username, LDAP_ESCAPE_FILTER, 0);
        $conn = ldap_connect('ldap.example.test', 636);
        return ldap_search($conn, 'dc=example,dc=test', "(uid={$escaped})");
    }

    public function escapeInOtherScope($username)
    {
        $escaped = ldap_escape($username, '', LDAP_ESCAPE_FILTER);
        return $escaped;
    }

    public function rawInDifferentScope($username)
    {
        $filter = "(uid={$escaped})";
        $conn = ldap_connect('ldap.example.test', 636);
        return ldap_search($conn, 'dc=example,dc=test', $filter);
    }
    public function conditionalTls($enableTls)
    {
        $conn = ldap_connect('ldap.example.test', 389);
        if ($enableTls) {
            ldap_start_tls($conn);
        }
        ldap_bind($conn, 'cn=user', 'password');
    }

    public function guaranteedTls()
    {
        $conn = ldap_connect('ldap.example.test', 389);
        ldap_start_tls($conn);
        ldap_bind($conn, 'cn=user', 'password');
        return ldap_search($conn, 'dc=example,dc=test', '(uid=demo)');
    }
}

