# ##################################################################################################
# ID 連携の E2E で、STS 専用モードの上流（stsldap）が利用者を引く LDAP のサーバ（OpenLDAP。#641）
#
#   **利用者のストアを LDAP に持つ組織の IdP**を、E2E の中に作る。
#   **上流（stsldap）は、外のストアの差し込み口（IExternalUserDirectory）の LDAP のサンプル
#   （root/programs/Samples/LdapUserDirectory）で、この LDAP から利用者を引き、パスワードを bind で確かめる。**
#
#   **設定（slapd.conf）と種の利用者（LDIF）は、起動のときに entrypoint.sh が作る**
#   （パスワードは compose の環境変数から受け、ここにもリポジトリにも書かない）。
#   **データは永続にしない**（作り直すたびに、種の利用者に戻る）。
# ##################################################################################################

FROM alpine:3.23

# slapd（openldap）・mdb のバックエンド・クライアント（ヘルスチェックの ldapwhoami）
RUN apk add --no-cache openldap openldap-back-mdb openldap-clients

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# **平文の LDAP（389）だけで待ち受ける**（compose の中の網だけで使い、ホストへは出さない。配備では LDAPS にする）
EXPOSE 389

ENTRYPOINT ["/entrypoint.sh"]
