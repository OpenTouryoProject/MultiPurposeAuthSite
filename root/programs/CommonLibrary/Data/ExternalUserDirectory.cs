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
//* クラス名        ：ExternalUserDirectory
//* クラス日本語名  ：STS 専用モードの外のストアの実装の決め方（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/20  玄人 幸道         新規（#595）
//*  2026/12/31  玄人 幸道         net10.0 で、deps.json に載らない bin の DLL（実装と、その依存）を読むようにした（#643）
//*  2026/12/31  玄人 幸道         CheckPassword で、空のパスワードを実装へ渡さずに断るようにした（#641）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
#if NETFX
using MultiPurposeAuthSite.Entity;
#else
using MultiPurposeAuthSite;
#endif

using System;
#if NETFX
#else
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Loader;
#endif

namespace MultiPurposeAuthSite.Data
{
    /// <summary>
    /// STS 専用モードの外のストア（`IExternalUserDirectory`）の実装を、設定から決める（#595）
    /// </summary>
    /// <remarks>
    /// **設定 `ExternalUserDirectoryType` に、実装の型のアセンブリ修飾名を書く**（例：`Contoso.MpasLdap.LdapUserDirectory, Contoso.MpasLdap`）。
    /// **実行の時に読み込んで作る**（レイトバインド）ので、**配備は、実装の DLL をサイトの `bin` に置き、設定を書くだけで差し替えられる**（MPAS のソースは直さない）。
    ///
    /// - **net10.0 では、サイトの `deps.json` に載らない bin の DLL を、パスで読む**（`Type.GetType` だけでは引けない。#643）。
    ///   **実装を `dotnet publish` した出力（実装の DLL・その `deps.json`・依存）を bin に写す**（`Create(string, string)`）
    /// - **空なら、既定の実装 `AdministratorUserDirectory`**（設定の管理者だけを返す。雛形のテスト用）
    /// - **読めない型・`IExternalUserDirectory` を実装していない型なら、例外で止める**。
    ///   **既定の実装に黙って倒さない**（LDAP のつもりの配備が、テスト用の管理者で動いてしまう）。
    ///   **起動の時に `Validate` を呼び、そこで止める**（両版の起動の処理）
    /// - **プロセスに 1 つを作り、要求をまたいで使う**（実装はスレッドセーフであること）
    /// </remarks>
    public static class ExternalUserDirectory
    {
        /// <summary>作った実装</summary>
        private static readonly Lazy<IExternalUserDirectory> _current =
            new Lazy<IExternalUserDirectory>(() => ExternalUserDirectory.Create(Config.ExternalUserDirectoryType));

        /// <summary>今の実装</summary>
        public static IExternalUserDirectory Current
        {
            get
            {
                return ExternalUserDirectory._current.Value;
            }
        }

        /// <summary>STS 専用モードなら、実装を作れるかを確かめる（作れなければ例外）</summary>
        /// <remarks>**両版の起動の処理から呼ぶ**（最初のサインインまで誤りに気付かない、を避ける）。</remarks>
        public static void Validate()
        {
            if (Util.Sts.OnlySts.STSOnly_P)
            {
                IExternalUserDirectory _ = ExternalUserDirectory.Current;
            }
        }

        /// <summary>STS 専用モード：影の行の利用者のパスワードを、外のストアで確かめる</summary>
        /// <param name="user">影の行（`CmnUserStore` が返したもの）</param>
        /// <param name="password">入力されたパスワード</param>
        /// <returns>合えば true</returns>
        /// <remarks>
        /// **影の行はパスワードのハッシュを持たない**（#595）。**引き直して、外のストアに居なくなった利用者は通さない。**
        /// **呼ぶのは、両版の `UserManager` の `VerifyPasswordAsync` と、ROPC の照合**（`CmnEndpoints.Token`）。
        /// </remarks>
        public static bool CheckPassword(ApplicationUser user, string password)
        {
            return ExternalUserDirectory.CheckPassword(ExternalUserDirectory.Current, user, password);
        }

        /// <summary>STS 専用モード：影の行の利用者のパスワードを、指定した外のストアで確かめる</summary>
        /// <param name="directory">外のストアの実装</param>
        /// <param name="user">影の行</param>
        /// <param name="password">入力されたパスワード</param>
        /// <returns>合えば true</returns>
        /// <remarks>
        /// **空のパスワードは、実装へ渡さずに断る**（#641）。**LDAP の simple bind は、空のパスワードを認証なしの bind として通すサーバがある**（RFC 4513 §5.1.2）ので、
        /// **空を断らずに bind する実装でも、空のパスワードでサインインさせない。**
        /// 以前は null だけを断り、空の文字列は実装へ渡していた（サインインの画面は入力の必須の確かめで先に断るが、ROPC は渡していた）。
        /// **単体テストにも使う**（`Current` はプロセスに 1 つなので、差し替えられない）。
        /// </remarks>
        public static bool CheckPassword(IExternalUserDirectory directory, ApplicationUser user, string password)
        {
            if (directory == null || user == null || string.IsNullOrEmpty(user.Id) || string.IsNullOrEmpty(password))
            {
                return false;
            }

            ExternalUser external = directory.FindById(user.Id);

            return ExternalUser.IsUsable(external)
                && string.Equals(external.Id, user.Id, StringComparison.OrdinalIgnoreCase)
                && directory.CheckPassword(external, password);
        }

        /// <summary>型の名前から、実装を作る</summary>
        /// <param name="typeName">アセンブリ修飾名（空なら既定の実装）</param>
        /// <returns>IExternalUserDirectory</returns>
        /// <remarks>**配備の確かめ（単体テスト）にも使う。** 作れなければ例外（`InvalidOperationException`）。</remarks>
        public static IExternalUserDirectory Create(string typeName)
        {
            return ExternalUserDirectory.Create(typeName, AppContext.BaseDirectory);
        }

        /// <summary>型の名前から、実装を作る（実装の DLL を探すフォルダを指定する）</summary>
        /// <param name="typeName">アセンブリ修飾名（空なら既定の実装）</param>
        /// <param name="binDirectory">
        /// 実装の DLL を探すフォルダ（**サイトの bin**。`Create(string)` は `AppContext.BaseDirectory` を渡す）。
        /// **net48 では使わない**（.NET Framework は、アプリのフォルダを探す）。
        /// </param>
        /// <returns>IExternalUserDirectory</returns>
        /// <remarks>
        /// **net10.0 の既定の読み込み（`AssemblyLoadContext.Default`）は、アプリの `deps.json` に載る DLL だけを引く**ので、
        /// **bin に置いただけの実装は、`Type.GetType` では引けない**（#643。#595 の文書の差し替え方が、net10.0 では起動で止まっていた）。
        /// **引けなければ、アセンブリ名の DLL を、このフォルダからパスで読む**（`LoadFromBin`）。
        /// **単体テストは、ここに一時のフォルダを渡して確かめる。**
        /// </remarks>
        public static IExternalUserDirectory Create(string typeName, string binDirectory)
        {
            if (string.IsNullOrWhiteSpace(typeName))
            {
                return new AdministratorUserDirectory();
            }

            Type type;

            try
            {
                type = Type.GetType(typeName.Trim(), throwOnError: false);
            }
            catch (Exception)
            {
                //  **`throwOnError: false` でも、読めないアセンブリ名（`..\x` など）・壊れた DLL は例外になる**（`FileLoadException`・`BadImageFormatException`）。
                //    **読めない型と同じ例外（下）で止める**（#643）。
                type = null;
            }

#if NETFX
#else
            //  **bin に置いただけの DLL は、deps.json に載らないので引けない**（#643）。パスで読む。
            if (type == null)
            {
                type = ExternalUserDirectory.LoadFromBin(typeName.Trim(), binDirectory);
            }
#endif

            if (type == null)
            {
                throw new InvalidOperationException(
                    "ExternalUserDirectoryType の型を読み込めません（" + typeName + "）。"
                    + "アセンブリ修飾名と、DLL がサイトの bin に在るかを確かめてください（#595）。");
            }

            if (!typeof(IExternalUserDirectory).IsAssignableFrom(type) || type.IsAbstract)
            {
                throw new InvalidOperationException(
                    "ExternalUserDirectoryType の型が IExternalUserDirectory を実装していません（" + typeName + "）。");
            }

            return (IExternalUserDirectory)Activator.CreateInstance(type);
        }

#if NETFX
#else
        #region bin の DLL を読む（net10.0。#643）

        /// <summary>依存を引くフォルダの登録の排他</summary>
        private static readonly object _resolveLock = new object();

        /// <summary>依存を引くフォルダ（`Resolving` を付けたもの）</summary>
        private static readonly HashSet<string> _resolveDirectories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>依存を引く、実装の `deps.json` の読み手（実装ごと）</summary>
        private static readonly List<AssemblyDependencyResolver> _resolvers = new List<AssemblyDependencyResolver>();

        /// <summary>読み手を作った実装の DLL</summary>
        private static readonly HashSet<string> _resolverPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>アセンブリ修飾名の型を、bin の DLL から読む</summary>
        /// <param name="typeName">アセンブリ修飾名（`型の名前, アセンブリ名[, Version=...]`）</param>
        /// <param name="binDirectory">DLL を探すフォルダ</param>
        /// <returns>型。読めなければ null（呼び出し元が例外にする）</returns>
        /// <remarks>
        /// - **読むのは、アセンブリ名の DLL（`<名前>.dll`）を、このフォルダの直下からだけ**。**名前は英数字と `.`・`_`・`-` だけを受ける**（`..`・区切りで bin の外を読ませない。`IsFileName`）
        /// - **既定の読み込みの文脈（`AssemblyLoadContext.Default`）に読む**（`IExternalUserDirectory` の型を、サイトと同じものにするため。別の文脈に読むと、同じ名前の別の型になり、実装していないと見なされる）
        /// - **実装が依存する DLL**（LDAP なら `System.DirectoryServices.Protocols`）**も、サイトが引けないときだけ、実装の `deps.json` か、同じフォルダから引く**（`Resolving`）。
        ///   **サイトが持つ DLL（deps.json に載る版）は、差し替えない**（`Resolving` は、既定の読み込みで引けなかったときだけ呼ばれる）
        /// </remarks>
        private static Type LoadFromBin(string typeName, string binDirectory)
        {
            int comma = typeName.IndexOf(',');

            if (comma <= 0 || string.IsNullOrEmpty(binDirectory))
            {
                return null;
            }

            string typePart = typeName.Substring(0, comma).Trim();
            string assemblyName;

            try
            {
                assemblyName = new AssemblyName(typeName.Substring(comma + 1).Trim()).Name;
            }
            catch (Exception)
            {
                return null; // 読めないアセンブリ名
            }

            if (!ExternalUserDirectory.IsFileName(assemblyName))
            {
                return null;
            }

            string directory = Path.GetFullPath(binDirectory);
            string path = Path.Combine(directory, assemblyName + ".dll");

            if (!File.Exists(path))
            {
                return null;
            }

            ExternalUserDirectory.AddResolving(directory, path);

            //  **既に読んであれば、それを使う**（同じ名前を 2 度読むと、例外になる）。
            Assembly assembly = AssemblyLoadContext.Default.Assemblies.FirstOrDefault(
                x => string.Equals(x.GetName().Name, assemblyName, StringComparison.OrdinalIgnoreCase))
                ?? AssemblyLoadContext.Default.LoadFromAssemblyPath(path);

            return assembly.GetType(typePart, throwOnError: false);
        }

        /// <summary>アセンブリ名を、そのままファイルの名前に使えるか</summary>
        /// <param name="name">アセンブリ名</param>
        /// <returns>英数字と `.`・`_`・`-` だけで、`.` で始まらず、`..` を含まないなら true</returns>
        internal static bool IsFileName(string name)
        {
            return !string.IsNullOrEmpty(name)
                && name.Length <= 200
                && name[0] != '.'
                && !name.Contains("..")
                && name.All(c => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-');
        }

        /// <summary>実装が依存する DLL を、実装の deps.json か、同じフォルダから引くようにする</summary>
        /// <param name="directory">フォルダ（フルパス）</param>
        /// <param name="path">実装の DLL</param>
        private static void AddResolving(string directory, string path)
        {
            lock (ExternalUserDirectory._resolveLock)
            {
                try
                {
                    if (ExternalUserDirectory._resolverPaths.Add(path))
                    {
                        //  **実装の deps.json**（`dotnet publish` が作る。ランタイムごとの版 `runtimes/<os>/lib/...` を引ける）。
                        ExternalUserDirectory._resolvers.Add(new AssemblyDependencyResolver(path));
                    }
                }
                catch (Exception)
                {
                    // **deps.json が無くても、同じフォルダからは引く**（下）。
                }

                if (!ExternalUserDirectory._resolveDirectories.Add(directory))
                {
                    return;
                }

                AssemblyLoadContext.Default.Resolving += (context, name) =>
                {
                    if (name == null || !ExternalUserDirectory.IsFileName(name.Name))
                    {
                        return null;
                    }

                    AssemblyDependencyResolver[] resolvers;

                    lock (ExternalUserDirectory._resolveLock)
                    {
                        resolvers = ExternalUserDirectory._resolvers.ToArray();
                    }

                    foreach (AssemblyDependencyResolver resolver in resolvers)
                    {
                        string resolved = resolver.ResolveAssemblyToPath(name);

                        if (!string.IsNullOrEmpty(resolved) && File.Exists(resolved))
                        {
                            return context.LoadFromAssemblyPath(resolved);
                        }
                    }

                    string candidate = Path.Combine(directory, name.Name + ".dll");

                    return File.Exists(candidate) ? context.LoadFromAssemblyPath(candidate) : null;
                };
            }
        }

        #endregion
#endif
    }
}
