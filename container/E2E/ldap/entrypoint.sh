#!/bin/sh
# ##################################################################################################
# E2E の LDAP のサーバ（OpenLDAP）を、設定と種の利用者を作ってから起動する（#641）
#
#   環境変数（compose が渡す。リポジトリに値を書かない）
#     LDAP_ADMIN_PASSWORD    : 管理の DN（cn=admin,dc=e2e,dc=example）のパスワード
#     LDAP_SERVICE_PASSWORD  : MPAS が検索に使う DN（cn=mpas,ou=services,dc=e2e,dc=example）のパスワード
#     LDAP_USER_PASSWORD     : 種の利用者のパスワード（全員同じ）
#
#   **種の利用者**（ou=people,dc=e2e,dc=example。uid と mail。識別子は slapd が作る entryUUID）
#     ldapuser1 / ldapuser1@ldap.e2e.example   : ほかのドメインの利用者
#     ldapuser2 / ldapuser2@ldap.e2e.example   : 同上（フィルタの挿し込み（ldapuser*）で 2 人に当たる）
#     ldap641   / ldap641@e2e641.example       : 下流のコンテナの stsldap の行の email_domains（e2e641.example）の利用者。下流に事前に登録して連携する（RT-641.7・.8）
#     ldap641b  / ldap641b@e2e641.example      : 同じドメインで、下流に登録しない利用者（create_users=false の行からは入れない）
#     ldaptri1〜3 / triple641@ldap.e2e.example : 3 人が持つメアド（検索の上限（2 件）を超える。RT-641.6）
#     dupuid641（ou=people と ou=extra の 2 人）・triuid641（ou=people・ou=extra・ou=extra2 の 3 人）: 同じ uid を持つ利用者（RT-641.6。ROPC は uid で引く）
#     ldapdup1・ldapdup2 / shared641@ldap.e2e.example : メアドが同じ 2 人（メアドでは 1 人に決まらないので、どちらにもしない）
#
#   **読む権限は、MPAS の DN だけに与える**（匿名では読めない。パスワードは bind の照合にだけ使える）。
# ##################################################################################################
set -eu

SUFFIX="dc=e2e,dc=example"
DATA=/var/lib/openldap/openldap-data
CONF=/etc/openldap/slapd.conf

: "${LDAP_ADMIN_PASSWORD:?LDAP_ADMIN_PASSWORD is required}"
: "${LDAP_SERVICE_PASSWORD:?LDAP_SERVICE_PASSWORD is required}"
: "${LDAP_USER_PASSWORD:?LDAP_USER_PASSWORD is required}"

mkdir -p "$DATA" /run/openldap

cat > "$CONF" <<CONFEOF
include /etc/openldap/schema/core.schema
include /etc/openldap/schema/cosine.schema
include /etc/openldap/schema/inetorgperson.schema

pidfile  /run/openldap/slapd.pid
argsfile /run/openldap/slapd.args

modulepath /usr/lib/openldap
moduleload back_mdb.so

# **認証なしの bind（DN と空のパスワード。RFC 4513 §5.1.2）を、わざと許す**（OpenLDAP の既定は断る）。
#   **許すサーバでも、MPAS の LDAP の実装が空のパスワードを断ること**を、E2E で測るため（RT-641.6）。**配備では許さない**
allow bind_anon_dn

# パスワードは bind の照合にだけ使える（誰にも読ませない）
access to attrs=userPassword
  by anonymous auth
  by * none

# 利用者は、MPAS の DN だけが読める（匿名・ほかの利用者は読めない）
access to *
  by dn.exact="cn=mpas,ou=services,$SUFFIX" read
  by * none

database mdb
maxsize  104857600
suffix   "$SUFFIX"
rootdn   "cn=admin,$SUFFIX"
rootpw   $(slappasswd -s "$LDAP_ADMIN_PASSWORD")
directory $DATA
index objectClass eq
index uid,mail eq
index entryUUID eq
CONFEOF

if [ ! -f "$DATA/data.mdb" ]; then
    USERPW=$(slappasswd -s "$LDAP_USER_PASSWORD")

    person() {
        cat <<PERSONEOF

dn: uid=$1,${3:+$3,}ou=people,$SUFFIX
objectClass: inetOrgPerson
uid: $1
cn: $1
sn: $1
mail: $2
userPassword: $USERPW
PERSONEOF
    }

    {
        cat <<SEEDEOF
dn: $SUFFIX
objectClass: dcObject
objectClass: organization
dc: e2e
o: E2E

dn: ou=people,$SUFFIX
objectClass: organizationalUnit
ou: people

dn: ou=services,$SUFFIX
objectClass: organizationalUnit
ou: services

dn: cn=mpas,ou=services,$SUFFIX
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: mpas
userPassword: $(slappasswd -s "$LDAP_SERVICE_PASSWORD")
SEEDEOF
        person ldapuser1 ldapuser1@ldap.e2e.example
        person ldapuser2 ldapuser2@ldap.e2e.example
        person ldap641 ldap641@e2e641.example
        person ldap641b ldap641b@e2e641.example
        person ldapdup1 shared641@ldap.e2e.example
        person ldapdup2 shared641@ldap.e2e.example
        person ldaptri1 triple641@ldap.e2e.example
        person ldaptri2 triple641@ldap.e2e.example
        person ldaptri3 triple641@ldap.e2e.example
        cat <<OUEOF

dn: ou=extra,ou=people,$SUFFIX
objectClass: organizationalUnit
ou: extra

dn: ou=extra2,ou=people,$SUFFIX
objectClass: organizationalUnit
ou: extra2
OUEOF
        person dupuid641 dupuid641a@ldap.e2e.example
        person dupuid641 dupuid641b@ldap.e2e.example ou=extra
        person triuid641 triuid641a@ldap.e2e.example
        person triuid641 triuid641b@ldap.e2e.example ou=extra
        person triuid641 triuid641c@ldap.e2e.example ou=extra2
    } > /tmp/seed.ldif

    slapadd -f "$CONF" -l /tmp/seed.ldif
    rm -f /tmp/seed.ldif
fi

chown -R ldap:ldap "$DATA" /run/openldap

# 前で動かす（-d 0 はログを出さずに前で動く。256 は要求ごとの記録）
exec slapd -d 256 -u ldap -g ldap -f "$CONF" -h "ldap:///"
