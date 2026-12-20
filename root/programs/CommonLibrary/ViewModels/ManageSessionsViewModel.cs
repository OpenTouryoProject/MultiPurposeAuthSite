//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：ManageSessionsViewModel
//* クラス日本語名  ：サインインしているセッションの一覧のVM
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/21  玄人 幸道         新規（#579 の区切り 2）
//**********************************************************************************

using System;
using System.Collections.Generic;

/// <summary>MultiPurposeAuthSite.ViewModels</summary>
namespace MultiPurposeAuthSite.ViewModels
{
    /// <summary>サインインしているセッションの 1 件（#579）</summary>
    public class UserSessionViewModel
    {
        /// <summary>記録の手がかり（`UserSessionProvider.HandleOf`。記録の識別子そのものは出さない）</summary>
        public string Handle { get; set; }

        /// <summary>サインインした時刻（UTC）</summary>
        public DateTime CreatedDate { get; set; }

        /// <summary>最後に使った時刻（UTC。1 分ごとに書き直す）</summary>
        public DateTime LastUsedDate { get; set; }

        /// <summary>サインインしたときの User-Agent</summary>
        public string UserAgent { get; set; }

        /// <summary>サインインしたときの送信元のアドレス</summary>
        public string IpAddress { get; set; }

        /// <summary>いまの要求のセッションか</summary>
        public bool IsCurrent { get; set; }
    }

    /// <summary>サインインしているセッションの一覧のVM（#579）</summary>
    /// <remarks>
    /// **利用者が、どの端末でサインインしているかを見て、個々に終えるための画面**である（OWASP ASVS 5.0.0 7.5.2）。
    /// **終えても、発行済みのトークン（refresh_token）は失効しない**（人の判断）。
    /// 「ほかのすべてのセッションを終える」は SecurityStamp を変えるので、refresh_token も失効する。
    /// </remarks>
    public class ManageSessionsViewModel : BaseViewModel
    {
        /// <summary>セッションの一覧</summary>
        public List<UserSessionViewModel> Sessions { get; set; }
    }
}
