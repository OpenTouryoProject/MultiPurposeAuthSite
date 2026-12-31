//**********************************************************************************
//* Copyright (C) 2026 Hitachi Solutions,Ltd.
//**********************************************************************************

#region Apache License
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
#endregion
//**********************************************************************************
//* クラス名        ：UsersAdminImportViewModel
//* クラス日本語名  ：利用者の一括取り込みの画面用のVM（テンプレート）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#640）
//**********************************************************************************

using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;

/// <summary>MultiPurposeAuthSite.ViewModels</summary>
namespace MultiPurposeAuthSite.ViewModels
{
    /// <summary>利用者の一括取り込みの画面用のVM（#640）</summary>
    public class UsersAdminImportViewModel : BaseViewModel
    {
        /// <summary>貼った一覧（`利用者名,メアド[,ロール]` の行）</summary>
        [Required(AllowEmptyStrings = false)]
        [Display(Name = "UsersAdminImportText", ResourceType = typeof(Resources.AdminViews))]
        public string Text { get; set; }

        /// <summary>行ごとの結果（取り込んだ後だけ）</summary>
        public List<UsersAdminImportResult> Results { get; set; }
    }

    /// <summary>取り込みの行ごとの結果（#640）</summary>
    public class UsersAdminImportResult
    {
        /// <summary>行の番号</summary>
        public int LineNumber { get; set; }

        /// <summary>利用者名</summary>
        public string UserName { get; set; }

        /// <summary>メアド</summary>
        public string Email { get; set; }

        /// <summary>作ったか</summary>
        public bool Created { get; set; }

        /// <summary>結果の文面</summary>
        public string Outcome { get; set; }
    }
}
