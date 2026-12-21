USE [master]
GO

IF EXISTS (select * from sysdatabases where name='UserStore')
BEGIN
	ALTER DATABASE [UserStore] SET SINGLE_USER
	DROP  DATABASE [UserStore]
END
GO

CREATE DATABASE [UserStore]
GO

USE [UserStore]
GO

-- TABLE
CREATE TABLE [Users](              -- Users
    [Id] [nvarchar](38) NOT NULL,            -- PK, guid
    [UserName] [nvarchar](256) NOT NULL,
    [NormalizedUserName] [nvarchar](256) NOT NULL,
    [Email] [nvarchar](256) NULL,
    [NormalizedEmail] [nvarchar](256) NOT NULL,
    [EmailConfirmed] [bit] NOT NULL,
    [PasswordHash] [nvarchar](max) NULL,
    [SecurityStamp] [nvarchar](max) NULL,
    [PhoneNumber] [nvarchar](256) NULL,
    [PhoneNumberConfirmed] [bit] NOT NULL,
    [TwoFactorEnabled] [bit] NOT NULL,
    [LockoutEndDateUtc] [datetime] NULL,
    [LockoutEnabled] [bit] NOT NULL,
    [AccessFailedCount] [int] NOT NULL,
    [TotpAuthenticatorKey] [nvarchar](256) NULL,
    -- 追加の情報
    --   **ClientID は落とした**（#307 の段階 5-a）。
    --     **所有者は Saml2OAuth2Data.OwnerUserId が持つ**（1 利用者 n クライアント）。
    [UnstructuredData] [nvarchar](max) NULL,
    [DeviceToken] [nvarchar](max) NULL,
    [CreatedDate] [smalldatetime] NOT NULL,
    [PasswordChangeDate] [smalldatetime] NOT NULL,
    [ConcurrencyStamp] [nvarchar](38) NULL,  -- 楽観排他（#316）
    CONSTRAINT [PK.Users] PRIMARY KEY NONCLUSTERED ([Id] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY] TEXTIMAGE_ON [PRIMARY]

CREATE TABLE [Roles](              -- Roles
    [Id] [nvarchar](38) NOT NULL,            -- PK, guid
    [Name] [nvarchar](256) NOT NULL,
    [NormalizedName] [nvarchar](256) NOT NULL,
    CONSTRAINT [PK.Roles] PRIMARY KEY NONCLUSTERED ([Id] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [UserRoles](          -- 関連エンティティ (Users *--- UserRoles ---* Roles)
    [UserId] [nvarchar](38) NOT NULL,        -- PK, guid
    [RoleId] [nvarchar](38) NOT NULL,        -- PK, guid
    CONSTRAINT [PK.UserRoles] PRIMARY KEY NONCLUSTERED (
        [UserId] ASC,
        [RoleId] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [UserLogins](       -- Users ---* UserLogins
    [UserId] [nvarchar](38) NOT NULL,          -- PK
    -- **連携キーの幅**（#292。上流が n 件になると、長い値を踏む確率が上がる）。
    --   LoginProvider : **相手の `iss` / entityID**（URI なので Const.MaxLengthOfUri と同じ 512）
    --   ProviderKey   : **相手の `sub` / NameID**（`sub` は 255 文字以内、persistent な
    --                   NameID は 256 文字以内と決まっている）
    --   **PK は 3 列で (38 + 512 + 256) * 2 = 1612 バイト**になる。
    --   **SQL Server 2016 以降が前提**（索引キーは 1700 バイトまで。2014 以前は 900）。
    [LoginProvider] [nvarchar](512) NOT NULL,  -- *PK
    [ProviderKey] [nvarchar](256) NOT NULL,    -- *PK
    CONSTRAINT [PK.UserLogins] PRIMARY KEY NONCLUSTERED (
        [UserId] ASC,
        [LoginProvider] ASC,
        [ProviderKey] ASC)
    WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [UserClaims](       -- Users ---* UserClaims
    [Id] [int] IDENTITY(1,1) NOT NULL,         -- PK (キー長に問題があるため[Id] [int]を使用)
    [UserId] [nvarchar](38) NOT NULL,          -- *PK
    [Issuer] [nvarchar](128) NOT NULL,         -- *PK
    [ClaimType] [nvarchar](1024) NULL,
    [ClaimValue] [nvarchar](1024) NULL,
    CONSTRAINT [PK.UserClaims] PRIMARY KEY CLUSTERED ([Id] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [TotpTokens](       -- Users ---* TotpTokens
    [UserId] [nvarchar](38) NOT NULL,          -- PK
    [LoginProvider] [nvarchar](128) NOT NULL,  -- *PK
    [Name] [nvarchar](128) NOT NULL,           -- *PK
    [Value] [nvarchar](2000) NULL,             -- （回復コードのハッシュを ; でつないで入れる。1 件 133 文字 × 10 件。以前は 128 で、平文のコードしか入らなかった。#564）
    CONSTRAINT [PK.TotpTokens] PRIMARY KEY NONCLUSTERED (
        [UserId] ASC,
        [LoginProvider] ASC,
        [Name] ASC)
    WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [AuthenticationCodeDictionary](
    [Key] [nvarchar](64) NOT NULL,           -- PK
    [Value] [nvarchar](max) NOT NULL,        -- AuthenticationCode
    [CreatedDate] [smalldatetime] NOT NULL,
    [UsedDate] [smalldatetime] NULL,         -- 引き換えた時刻（NULL なら未使用）。再利用に気付くため、期限まで残す（#421）
    CONSTRAINT [PK.AuthenticationCodeDictionary] PRIMARY KEY NONCLUSTERED ([Key] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [RefreshTokenDictionary](
    [Key] [nvarchar](256) NOT NULL,          -- PK
    [Value] [nvarchar](max) NOT NULL,        -- RefreshToken
    [CreatedDate] [smalldatetime] NOT NULL,
    [FamilyId] [nvarchar](64) NOT NULL,      -- 一族（同じ認可から派生したもの）の識別子（#188）
    [UsedDate] [smalldatetime] NULL,         -- 使った時刻（NULL なら未使用）（#188）
    CONSTRAINT [PK.RefreshTokenDictionary] PRIMARY KEY NONCLUSTERED ([Key] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

-- sub（Subject Identifier）の対応表（#151 の段階 2）
--   **発行した sub を記録する。** 以後はここから引くので、
--   subject_types の既定や PPID の作り方を変えても、**発行済みの sub は動かない。**
--   Sector : client_id か、"host:" ＋ sector_identifier_uri のホスト名（pairwise の登録で、在れば。#364）
--            （列の意味は「Sector Identifier」。OIDC Core 8.1）
--   Sub    : uname のとき利用者名（最大 256）、public のとき UserId、pairwise のとき PPID
CREATE TABLE [SubjectIdentifier](
    [Sector] [nvarchar](256) NOT NULL,       -- *PK, Sector Identifier（client_id か host:＋ホスト名。#364）
    [UserId] [nvarchar](38) NOT NULL,        -- *PK, guid
    [Sub] [nvarchar](256) NOT NULL,          -- 発行した sub
    [CreatedDate] [smalldatetime] NOT NULL,
    CONSTRAINT [PK.SubjectIdentifier] PRIMARY KEY NONCLUSTERED ([Sector] ASC, [UserId] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [ConsentGrant](   -- 同意の記録（#272 の段階 2）
    [UserId] [nvarchar](38) NOT NULL,              -- *PK, guid
    [ClientID] [nvarchar](256) NOT NULL,        -- *PK
    [Scopes] [nvarchar](1024) NOT NULL,           -- 許可した scope（空白区切り。辞書順）
    [CreatedDate] [smalldatetime] NOT NULL,
    [UpdatedDate] [smalldatetime] NOT NULL,  -- scope を足したときに更新
    CONSTRAINT [PK.ConsentGrant] PRIMARY KEY NONCLUSTERED ([UserId] ASC, [ClientID] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

-- セッション × クライアントの台帳（#310 の段階 1）
--   **「このセッションで、どのクライアントに、どの sid を名乗ったか」**を持つ。
--   **sid はクライアントごとに別の値**である（pairwise の sub を分けた意味を消さないため）。
--   **ログアウトを伝える先**は、この表から引く（#310 の段階 2・3）。
CREATE TABLE [SessionClient](
    [SessionId] [nvarchar](38) NOT NULL,     -- *PK, guid（OP のセッション。Cookie が持つ値）
    [ClientID] [nvarchar](256) NOT NULL,     -- *PK
    [Sid] [nvarchar](38) NOT NULL,           -- そのクライアントに名乗った sid（guid）
    [UserId] [nvarchar](38) NOT NULL,        -- Users.Id
    [CreatedDate] [smalldatetime] NOT NULL,
    CONSTRAINT [PK.SessionClient] PRIMARY KEY NONCLUSTERED ([SessionId] ASC, [ClientID] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [UserSessions](   -- サインインしたセッションの記録（#579。認証のチケットが Id を持つ。記録の無いチケットは断る）
    [Id] [nvarchar](38) NOT NULL,            -- PK, guid（認証のチケットが持つ値）
    [UserId] [nvarchar](38) NOT NULL,        -- Users.Id
    [StampHash] [nvarchar](64) NOT NULL,     -- サインインした時の SecurityStamp の指紋（BASE64URL(SHA-256)。43文字）
    [CreatedDate] [datetime] NOT NULL,       -- サインインした時刻（UTC）
    [LastUsedDate] [datetime] NOT NULL,      -- 最後に使った時刻（UTC。1 分ごとに書き直す）
    [UserAgent] [nvarchar](256) NULL,        -- サインインした時の User-Agent（列の幅で切る。Oracle とそろえて NULL を許す）
    [IpAddress] [nvarchar](45) NULL,         -- サインインした時の送信元のアドレス（同上）
    CONSTRAINT [PK.UserSessions] PRIMARY KEY NONCLUSTERED ([Id] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [CustomizedConfirmation](
    [UserId] [nvarchar](38) NOT NULL,        -- PK, guid
    [Value] [nvarchar](max) NOT NULL,        -- Value
    [CreatedDate] [smalldatetime] NOT NULL,
    CONSTRAINT [PK.CustomizedConfirmation] PRIMARY KEY NONCLUSTERED ([UserId] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [Saml2OAuth2Data](   -- 専用列に切り出した（#270）
    [ClientID] [nvarchar](256) NOT NULL,     -- PK
    [ClientSecret] [nvarchar](512) NULL,        -- 暗号文が入る（#297）
    [RedirectUriSaml] [nvarchar](2000) NULL,         -- Const.MaxLengthOfUriList（空白区切りの列挙。#463）
    [RedirectUriCode] [nvarchar](2000) NULL,         -- Const.MaxLengthOfUriList（空白区切りの列挙。#306）
    [RedirectUriToken] [nvarchar](2000) NULL,        -- Const.MaxLengthOfUriList（空白区切りの列挙。#306）
    [PostLogoutRedirectUri] [nvarchar](2000) NULL,   -- Const.MaxLengthOfUriList（空白区切りの列挙。#426）
    [WebOrigins] [nvarchar](max) NULL,               -- 空白・カンマ区切りの列挙
    [JwkRsaPublickey] [nvarchar](max) NULL,
    [JwkECDsaPublickey] [nvarchar](max) NULL,
    [TlsClientAuthSubjectDn] [nvarchar](512) NULL,
    [SubjectTypes] [nvarchar](32) NULL,
    [IdTokenSignedResponseAlg] [nvarchar](16) NULL,
    [TokenEndpointAuthSigningAlg] [nvarchar](16) NULL,
    [RequestObjectSigningAlg] [nvarchar](16) NULL,
    [ClientMode] [nvarchar](32) NULL,                -- client_mode
    [RequirePkce] [bit] NOT NULL,
    [ClientName] [nvarchar](256) NULL,               -- Users.UserName と同じ幅
    -- RFC 7591 §2 のクライアント メタデータ（#307 の段階 1）。末尾に足してある（ALTER … ADD で揃う）
    [Scopes] [nvarchar](2000) NULL,                  -- Const.MaxLengthOfScopeList（空白区切りの列挙）
    [GrantTypes] [nvarchar](256) NULL,               -- Const.MaxLengthOfTypeList（空白区切りの列挙）
    [ResponseTypes] [nvarchar](256) NULL,            -- Const.MaxLengthOfTypeList（空白区切り。要素内の空白は「+」）
    [JwksUri] [nvarchar](512) NULL,                  -- Const.MaxLengthOfUri（段階 1 では動的登録で受け付けない）
    [ClientUri] [nvarchar](512) NULL,                -- Const.MaxLengthOfUri
    [LogoUri] [nvarchar](512) NULL,                  -- Const.MaxLengthOfUri
    [TosUri] [nvarchar](512) NULL,                   -- Const.MaxLengthOfUri
    [PolicyUri] [nvarchar](512) NULL,                -- Const.MaxLengthOfUri
    [Contacts] [nvarchar](2000) NULL,                -- Const.MaxLengthOfContacts（空白区切りの列挙）
    [SoftwareId] [nvarchar](256) NULL,               -- Const.MaxLengthOfSoftwareId
    [SoftwareVersion] [nvarchar](64) NULL,           -- Const.MaxLengthOfSoftwareVersion
    -- RFC 7592 の管理 API（#307 の段階 2）。末尾に足してある（ALTER … ADD で揃う）
    [RegistrationAccessToken] [nvarchar](128) NULL,   -- Const.MaxLengthOfTokenHash（ハッシュが入る）
    -- クライアント認証の方法（#307 の段階 3）。末尾に足してある（ALTER … ADD で揃う）
    [TokenEndpointAuthMethod] [nvarchar](32) NULL,    -- Const.MaxLengthOfAuthMethod（空なら秘密ベースの 2 つ）
    -- 所有者（#307 の段階 5-a）。末尾に足してある（ALTER … ADD で揃う）
    --   **Users.Id を指す**（**名前ではない** — 利用者名を変えても切れない）。
    --   **NULL 可** : **持ち主の居ない登録**（構成ファイル発の種データ・移行中の行）が在り得る。
    [OwnerUserId] [nvarchar](38) NULL,                -- Users.Id と同じ幅
    -- ログアウトを伝える先（#310 の段階 2）。末尾に足してある（ALTER … ADD で揃う）
    --   **logout_token を POST する先**（Back-Channel Logout 1.0 §2.2）。
    --   **空なら、その RP には伝えない。**
    [BackChannelLogoutUri] [nvarchar](512) NULL,      -- Const.MaxLengthOfUri
    -- ブラウザ経由で伝える先（#310 の段階 3）。末尾に足してある（ALTER … ADD で揃う）
    --   **iframe で開く URL**（Front-Channel Logout 1.0 §2）。**空なら伝えない。**
    [FrontChannelLogoutUri] [nvarchar](512) NULL,     -- Const.MaxLengthOfUri
    -- プロファイルの強制（#346 の段階 1）。末尾に足してある（ALTER … ADD で揃う）
    --   **既定は 0**（強制しない）。**ALTER で足すとき、既存の行を 0 で埋めるために既定値を付けた。**
    [RequirePar] [bit] NOT NULL DEFAULT 0,                 -- require_pushed_authorization_requests（RFC 9126 §6）
    [RequireSignedRequestObject] [bit] NOT NULL DEFAULT 0, -- require_signed_request_object（RFC 9101 §10.5）
    [DPoPBoundAccessTokens] [bit] NOT NULL DEFAULT 0,      -- dpop_bound_access_tokens（RFC 9449 §5.2）
    [TlsCertBoundAccessTokens] [bit] NOT NULL DEFAULT 0,   -- tls_client_certificate_bound_access_tokens（RFC 8705 §3.4）
    -- pairwise の Sector（#364）。末尾に足してある（ALTER … ADD で揃う）
    [SectorIdentifierUri] [nvarchar](512) NULL,      -- sector_identifier_uri（OIDC Registration 1.0 §2）。Const.MaxLengthOfUri
    -- JARM の署名 alg（#370）。末尾に足してある（ALTER … ADD で揃う）
    [AuthorizationSignedResponseAlg] [nvarchar](16) NULL, -- authorization_signed_response_alg（JARM §3）
    [RequestUris] [nvarchar](2000) NULL,             -- request_uris（OIDC Registration 1.0 §2。#374）。Const.MaxLengthOfRequestUris（空白区切りの列挙）
    -- 画面に出す名前（#430）。末尾に足してある（ALTER … ADD で揃う）。**ClientName（識別の名前・利用者名）とは別**
    [ClientDisplayName] [nvarchar](256) NULL,        -- client_name（OIDC Registration 1.0 §2）。Const.MaxLengthOfClientDisplayName
    CONSTRAINT [PK.Saml2OAuth2Data] PRIMARY KEY NONCLUSTERED ([ClientID] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [IdFederationUpstreams](   -- ID 連携の上流 IdP の登録（#292 の段階 2）
    -- **設定（appSettings の IdFederationUpstreams）と同じ項目**を持つ。
    --   **設定 → DB の順に見て、両方使う**（クライアント登録と同じ流儀）。
    --   **UpstreamKey が、設定の「鍵」に当たる**（Key は予約語なので避けた）。
    [UpstreamKey] [nvarchar](128) NOT NULL,   -- PK
    [DisplayName] [nvarchar](256) NULL,       -- 画面に出す名前（空なら鍵）
    [Protocol] [nvarchar](16) NOT NULL,       -- oidc / saml2
    [Enabled] [bit] NOT NULL,
    [Issuer] [nvarchar](256) NULL,            -- 期待する iss（OIDC）/ entityID（SAML2）
    [ClientID] [nvarchar](256) NULL,          -- 上流に登録された自分の client_id
    [ClientSecret] [nvarchar](512) NULL,      -- 同上（**暗号文が入る**。#297）
    [DiscoveryUrl] [nvarchar](512) NULL,      -- Const.MaxLengthOfUri
    [JwkSetUri] [nvarchar](512) NULL,         -- Const.MaxLengthOfUri
    [MetadataUrl] [nvarchar](512) NULL,       -- Const.MaxLengthOfUri
    [CerFilePath] [nvarchar](512) NULL,       -- 倒れ先の証明書（パス）
    [AuthorizeEndpoint] [nvarchar](512) NULL, -- Const.MaxLengthOfUri
    [TokenEndpoint] [nvarchar](512) NULL,     -- Const.MaxLengthOfUri
    [UserInfoEndpoint] [nvarchar](512) NULL,  -- Const.MaxLengthOfUri
    [SsoEndpoint] [nvarchar](512) NULL,       -- Const.MaxLengthOfUri
    -- **この上流へ送る AuthnRequest に署名する鍵**（#292 の段階 4-b）。空なら共通設定。
    [SigningPfxFilePath] [nvarchar](512) NULL,
    [SigningPfxPassword] [nvarchar](512) NULL,  -- 暗号文が入る（#297）
    CONSTRAINT [PK.IdFederationUpstreams] PRIMARY KEY NONCLUSTERED ([UpstreamKey] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [SoftwareStatementIssuers](   -- software_statement の発行者の登録（#308 の段階 1）
    -- **設定（appSettings の SoftwareStatementIssuers）と同じ項目**を持つ。
    --   **設定 → DB の順に見て、両方使う**（IdFederationUpstreams と同じ流儀。#292 の段階 2）。
    --   **IssuerKey が、設定の「鍵」に当たる**（Key は予約語なので避けた）。
    --
    -- **これは「ベンダ（発行者）の台帳」**である。**クライアントの登録ではない**
    --   （あちらは Saml2OAuth2Data。**件数も変わり方も違う**）。
    [IssuerKey] [nvarchar](128) NOT NULL,      -- PK
    [DisplayName] [nvarchar](256) NULL,        -- 画面・ログに出す名前（空なら鍵）
    [Enabled] [bit] NOT NULL,
    [Issuer] [nvarchar](256) NULL,             -- 期待する iss（完全一致。RFC 7591 2.3）
    -- **検証鍵**。**空白かカンマ区切りで n 本**（#307 の段階 6。鍵の入れ替え）
    [CerFilePath] [nvarchar](512) NULL,        -- ファイルで置く場合
    [CerBody] [nvarchar](max) NULL,            -- **本文で持つ場合**（PEM / Base64。**公開鍵なので平文**）
    [Alg] [nvarchar](16) NULL,                 -- 空なら RS256
    -- **この発行者に許す上限**（#307 の段階 6。空なら絞らない）
    [AllowedScope] [nvarchar](2000) NULL,      -- 空白区切りの列挙
    [AllowedGrantTypes] [nvarchar](2000) NULL, -- 空白区切りの列挙
    CONSTRAINT [PK.SoftwareStatementIssuers] PRIMARY KEY NONCLUSTERED ([IssuerKey] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [FIDO2Data](
    [PublicKeyId] [nvarchar](256) NOT NULL,  -- PK, base64url
    [UserName] [nvarchar](256) NOT NULL,     -- Value
    [UnstructuredData] [nvarchar](max) NULL, -- FIDO2 Unstructured Data
    CONSTRAINT [PK.FIDO2Data] PRIMARY KEY NONCLUSTERED ([PublicKeyId] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [DeviceAuthZData](
    [Id] [int] IDENTITY(1,1) NOT NULL,                   -- PK (キー長に問題があるため[Id] [int]を使用)
    [DeviceCode] [nvarchar](38) NOT NULL,                -- device_code(guid)
    [UserCode] [nvarchar](10) NOT NULL,                  -- user_code(10文字以下)
    [AuthReqExp] [bigint] NOT NULL,                      -- UNIX時刻(long)
    [TempData] [nvarchar](256) NULL,                     -- TempData
    [AuthZCode] [nvarchar](64) NULL,                     -- AuthZCode
    [Result] [bit] NULL,                                 -- Result of Verify
    -- **最後にポーリングされた時刻**（UNIX 時刻。#305 の段階 1）。
    --   **interval より短い間隔で来たら slow_down を返す**（RFC 8628 §3.5 / CIBA §11）。
    --   **NULL は「まだ 1 度も来ていない」**（初回は slow_down にしない）。
    [LastPolledAt] [bigint] NULL,
    CONSTRAINT [PK.DeviceAuthZData] PRIMARY KEY NONCLUSTERED ([Id] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [CibaData](
    [Id] [int] IDENTITY(1,1) NOT NULL,                   -- PK (キー長に問題があるため[Id] [int]を使用)
    [ClientNotificationToken] [nvarchar](800) NOT NULL,  -- 乱数(800)
    [AuthReqId] [nvarchar](800) NOT NULL,                -- 乱数(800)
    [AuthReqExp] [bigint] NOT NULL,                      -- UNIX時刻(long)
    [AuthZCode] [nvarchar](64) NOT NULL,                 -- AuthZCode
    [UnstructuredData] [nvarchar](max) NULL,             -- binding_message, user_code, etc.
    [Result] [bit] NULL,                                 -- Result of CIBA
    [UserId] [nvarchar](128) NULL,                       -- 承認する利用者 (Users.Id)
    -- **auth_req_id を出したクライアント**（#387）。**トークン要求のクライアントと違えば、記録に触れずに invalid_grant**（CIBA Core 1.0 §11）。
    --   **NULL は、列を足す前に作られた要求**（照合できないので断る）。
    [ClientID] [nvarchar](256) NULL,
    -- **最後にポーリングされた時刻**（UNIX 時刻。#305 の段階 1）。
    --   **interval より短い間隔で来たら slow_down を返す**（RFC 8628 §3.5 / CIBA §11）。
    --   **NULL は「まだ 1 度も来ていない」**（初回は slow_down にしない）。
    [LastPolledAt] [bigint] NULL,
    CONSTRAINT [PK.CibaData] PRIMARY KEY NONCLUSTERED ([Id] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

-- **認証の失敗を数える**（#305 の段階 2）。
--   **何に対する失敗か**は鍵の接頭辞で分ける（`client:<client_id>` / `device_verify:<利用者>`）。
--   **一定回数で一定時間断る**（`AuthFailureMaxAttempts` / `AuthFailureLockoutSeconds`）。
--   **成功したら消す。** **表に持つ**ので、インスタンスを増やしても効く。
CREATE TABLE [AuthFailure](
    [FailureKey] [nvarchar](256) NOT NULL,   -- PK（client:<client_id> / device_verify:<利用者>）
    [FailedCount] [int] NOT NULL,            -- 連続して失敗した回数
    [LockoutEndAt] [bigint] NULL,            -- 断る期限（UNIX時刻。NULL は断っていない）
    CONSTRAINT [PK.AuthFailure] PRIMARY KEY NONCLUSTERED ([FailureKey] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [OAuth2Revocation](
    [Jti] [nvarchar](38) NOT NULL,            -- PK, guid
    [CreatedDate] [smalldatetime] NOT NULL,
    [ExpiresAt] [bigint] NULL,                -- access_token の exp（UNIX 秒）。過ぎたら消す（#322）
    CONSTRAINT [PK.OAuth2Revocation] PRIMARY KEY NONCLUSTERED ([Jti] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

CREATE TABLE [RequestObject](
    [Urn] [nvarchar](38) NOT NULL,            -- PK, guid（接頭辞付きのキーも入る。38文字に収まるものだけ。#243）
    [Value] [nvarchar](max) NULL,             -- RequestObject（大きさの上限は RequestObjectMaxLength。#513）
    [CreatedDate] [smalldatetime] NOT NULL,
    CONSTRAINT [PK.RequestObject] PRIMARY KEY NONCLUSTERED ([Urn] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

-- 使い切りの記録（一度使った値を、期限まで二度と通さない）の汎用の表（#585）
--   **名前の空間（Kind）で用途を分ける**（`jwt-assertion`（client_assertion・JWT Bearer）・`saml2-request`（ID 連携の SAML2）・`dpop-proof`・`ciba-jti`・`2fa-code`）。**Id は値の指紋**（BASE64URL(SHA-256)。43文字）。
--   **#587 で、表 ClientAssertion・DPoPProof の記録と、RequestObject の表に相乗りしていた CIBA の jti をこの表へ移し、2 つの表を消した。**
--   **一度の書き込みで決める**（主キーの違反なら 2 回目）。**書き込みのついでに、KeepUntil を過ぎた行を消す。**
CREATE TABLE [UsedOnce](
    [Kind] [nvarchar](32) NOT NULL,           -- *PK, 名前の空間（用途）
    [Id] [nvarchar](64) NOT NULL,             -- *PK, 値の指紋（BASE64URL(SHA-256)。43文字）
    [KeepUntil] [datetime] NOT NULL,          -- 掃除の基準（分で丸めて早く消さないよう datetime）
    CONSTRAINT [PK.UsedOnce] PRIMARY KEY NONCLUSTERED ([Kind] ASC, [Id] ASC)
        WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, IGNORE_DUP_KEY = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
) ON [PRIMARY]

-- INDEX
---- Users
CREATE UNIQUE NONCLUSTERED INDEX [UserNameIndex] ON [Users] ([UserName] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE UNIQUE NONCLUSTERED INDEX [NormalizedUserNameIndex] ON [Users] ([NormalizedUserName] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE UNIQUE NONCLUSTERED INDEX [NormalizedEmailIndex] ON [Users] ([NormalizedEmail] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- Roles
CREATE UNIQUE NONCLUSTERED INDEX [RoleNameIndex] ON [Roles] ([Name] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE UNIQUE NONCLUSTERED INDEX [NormalizedNameIndex] ON [Roles] ([NormalizedName] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- DeviceAuthZData
CREATE UNIQUE NONCLUSTERED INDEX [DeviceAuthZDeviceCodeIndex] ON [DeviceAuthZData] ([DeviceCode] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE UNIQUE NONCLUSTERED INDEX [DeviceAuthZUserCodeIndex] ON [DeviceAuthZData] ([UserCode] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- CibaData
CREATE UNIQUE NONCLUSTERED INDEX [CibaClientNotificationTokenIndex] ON [CibaData] ([ClientNotificationToken] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE UNIQUE NONCLUSTERED INDEX [CibaAuthReqIdIndex] ON [CibaData] ([AuthReqId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- UserRoles
CREATE NONCLUSTERED INDEX [IX_UserRoles.UserId] ON [UserRoles] ([UserId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE NONCLUSTERED INDEX [IX_UserRoles.RoleId] ON [UserRoles] ([RoleId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- UserLogins
CREATE NONCLUSTERED INDEX [IX_UserLogins.UserId] ON [UserLogins] ([UserId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- UserClaims
CREATE NONCLUSTERED INDEX [IX_UserClaims.UserId] ON [UserClaims] ([UserId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- SubjectIdentifier
---- **逆引き（sub → 利用者）用。** 同じ Sector で 2 人が同じ sub を持ってはいけないので一意
CREATE UNIQUE NONCLUSTERED INDEX [IX_SubjectIdentifier.Sector_Sub] ON [SubjectIdentifier] ([Sector] ASC, [Sub] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- TotpTokens
CREATE NONCLUSTERED INDEX [IX_TotpTokens.UserId] ON [TotpTokens] ([UserId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- SessionClient
---- **逆引き（sid → セッション）用。** sid は新しい guid なので一意（#310 の段階 1）
CREATE UNIQUE NONCLUSTERED INDEX [IX_SessionClient.Sid] ON [SessionClient] ([Sid] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, IGNORE_DUP_KEY = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE NONCLUSTERED INDEX [IX_SessionClient.UserId] ON [SessionClient] ([UserId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
---- 外部キーの子の列（#329）。**無いと、親の削除が子の表を全件走査し、同時の削除とデッドロックする**
CREATE NONCLUSTERED INDEX [IX_Saml2OAuth2Data.OwnerUserId] ON [Saml2OAuth2Data] ([OwnerUserId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE NONCLUSTERED INDEX [IX_FIDO2Data.UserName] ON [FIDO2Data] ([UserName] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE NONCLUSTERED INDEX [IX_SubjectIdentifier.UserId] ON [SubjectIdentifier] ([UserId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]
CREATE NONCLUSTERED INDEX [IX_UserSessions.UserId] ON [UserSessions] ([UserId] ASC) WITH (PAD_INDEX = OFF, STATISTICS_NORECOMPUTE = OFF, SORT_IN_TEMPDB = OFF, DROP_EXISTING = OFF, ONLINE = OFF, ALLOW_ROW_LOCKS = ON, ALLOW_PAGE_LOCKS = ON) ON [PRIMARY]

-- CONSTRAINT
---- UserRoles
ALTER TABLE [UserRoles] WITH CHECK ADD CONSTRAINT [FK.UserRoles.Users_UserId] FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
ALTER TABLE [UserRoles] WITH CHECK ADD CONSTRAINT [FK.UserRoles.Roles_RoleId] FOREIGN KEY([RoleId]) REFERENCES [Roles] ([Id]) ON DELETE NO ACTION -- 使用中のRoleは削除できない。
---- UserLogins
ALTER TABLE [UserLogins] WITH CHECK ADD CONSTRAINT [FK.UserLogins.Users_UserId] FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
---- UserClaims
ALTER TABLE [UserClaims] WITH CHECK ADD CONSTRAINT [FK.UserClaims.Users_UserId] FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
---- TotpTokens
ALTER TABLE [TotpTokens] WITH CHECK ADD CONSTRAINT [FK.TotpTokens.Users_UserId] FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
---- Saml2OAuth2Data
-- **所有者は OwnerUserId で結ぶ**（#307 の段階 5-a）。
--   **以前は ClientID → Users.ClientID だった** — **あれが「1 利用者 1 クライアント」の本体**で、
--   **登録の client_id が、どれかの利用者の 1 枠に載っていることを強制していた。**
--   **NULL 可なので、持ち主の居ない登録は残る**（利用者を消しても消えない）。
ALTER TABLE [Saml2OAuth2Data] WITH CHECK ADD CONSTRAINT [FK.Saml2OAuth2Data.Users_OwnerUserId] FOREIGN KEY([OwnerUserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
---- FIDO2Data
ALTER TABLE [FIDO2Data] WITH CHECK ADD CONSTRAINT [FK.FIDO2Data.Users_UserName] FOREIGN KEY([UserName]) REFERENCES [Users] ([UserName]) ON DELETE CASCADE
---- ConsentGrant
ALTER TABLE [ConsentGrant] WITH CHECK ADD CONSTRAINT [FK.ConsentGrant.Users_UserId] FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
---- SubjectIdentifier
ALTER TABLE [SubjectIdentifier] WITH CHECK ADD CONSTRAINT [FK.SubjectIdentifier.Users_UserId] FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
---- SessionClient
ALTER TABLE [SessionClient] WITH CHECK ADD CONSTRAINT [FK.SessionClient.Users_UserId] FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
---- UserSessions（#579）
ALTER TABLE [UserSessions] WITH CHECK ADD CONSTRAINT [FK.UserSessions.Users_UserId] FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
