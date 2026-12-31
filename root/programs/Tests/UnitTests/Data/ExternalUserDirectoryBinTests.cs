//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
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
//* クラス名        ：ExternalUserDirectoryBinTests
//* クラス日本語名  ：STS 専用モードの外のストアの実装を、bin の DLL から読むテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規作成（#643）
//**********************************************************************************

using System;
using System.IO;
using System.Reflection;
using System.Reflection.Emit;

using MultiPurposeAuthSite.Data;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Data
{
    /// <summary>
    /// STS 専用モードの外のストアの実装を、**テストの deps.json に載らない DLL** から読む（`ExternalUserDirectory.Create`。#643）
    /// </summary>
    /// <remarks>
    /// **サイトの bin に置いただけの DLL は、net10.0 の既定の読み込みでは引けない**（deps.json に載らない）。
    /// **テストの中で DLL を作り（`PersistedAssemblyBuilder`）、一時のフォルダに書いて**、そのフォルダを bin として渡す。
    /// **アセンブリ名は毎回変える**（既定の読み込みの文脈に読んだ DLL は、プロセスの終わりまで外せない）。
    /// </remarks>
    public class ExternalUserDirectoryBinTests : IDisposable
    {
        /// <summary>bin の外（1 つ上のフォルダ）に置く、読めてしまう実装のアセンブリ名</summary>
        private const string Outside = "MpasExtDirOutside643";

        /// <summary>bin の代わりのフォルダ</summary>
        private readonly string _bin;

        /// <summary>コンストラクタ</summary>
        public ExternalUserDirectoryBinTests()
        {
            this._bin = Path.Combine(Path.GetTempPath(), "mpas643_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(this._bin);
        }

        /// <summary>後片付け（読んだ DLL は外せないので、消せなければ残す）</summary>
        public void Dispose()
        {
            try
            {
                Directory.Delete(this._bin, true);
            }
            catch (Exception)
            {
                // 読み込んだ DLL は Windows では消せない（一時のフォルダに残る）。
            }
        }

        /// <summary>bin に置いただけの実装（とその依存）を、型の名前で作れる</summary>
        [Fact]
        [Basis("設計：ExternalUserDirectory.Create(string, string) の remarks / #643")]
        public void binに置いただけの実装とその依存を型の名前で作れる()
        {
            string suffix = Guid.NewGuid().ToString("N");
            string dependency = "MpasExtDirDep" + suffix;
            string plugin = "MpasExtDirPlugin" + suffix;

            ExternalUserDirectoryBinTests.WriteDependency(this._bin, dependency);
            ExternalUserDirectoryBinTests.WritePlugin(this._bin, plugin, dependency);

            string typeName = "Probe643.Dir, " + plugin;

            //  前提：テストの deps.json に載らないので、型の名前だけでは引けない（#643 の現象）。
            Assert.Null(Type.GetType(typeName, throwOnError: false));

            IExternalUserDirectory directory = ExternalUserDirectory.Create(typeName, this._bin);

            Assert.Equal("Probe643.Dir", directory.GetType().FullName);
            Assert.Null(directory.FindById("x"));

            //  **依存の DLL も、同じフォルダから引く**（CheckPassword は依存の Dep.Name() と比べる）。
            Assert.True(directory.CheckPassword(null, "dep643"));
            Assert.False(directory.CheckPassword(null, "other"));

            //  2 度目も作れる（同じアセンブリを読み直さない）。
            Assert.Equal("Probe643.Dir", ExternalUserDirectory.Create(typeName, this._bin).GetType().FullName);
        }

        /// <summary>bin の外を指すアセンブリ名・在らない DLL・実装していない型は、読まずに例外で止める</summary>
        /// <param name="assemblyName">アセンブリ名</param>
        [Theory]
        [InlineData("..\\" + ExternalUserDirectoryBinTests.Outside)]
        [InlineData("../" + ExternalUserDirectoryBinTests.Outside)]
        [InlineData("sub/../../" + ExternalUserDirectoryBinTests.Outside)]
        [InlineData("{parent}/" + ExternalUserDirectoryBinTests.Outside)]
        [InlineData(".MpasExtDirHidden")]
        [InlineData("MpasExtDirNoSuchFile")]
        [Basis("設計：ExternalUserDirectory.LoadFromBin の remarks / #643")]
        public void binの外を指す名前と在らないDLLは読まずに止める(string assemblyName)
        {
            //  **bin の外（1 つ上のフォルダ）に、読めてしまう実装を置いておく**（名前の確かめが無ければ、`../` などで読めて、作れてしまう）。
            //    **.NET のアセンブリ名の読み方は、`../x`・`sub/x`・`/tmp/x` を名前として通す**（`..\x`・`C:\x` は例外）。
            string parent = Path.GetDirectoryName(this._bin);

            if (!File.Exists(Path.Combine(parent, ExternalUserDirectoryBinTests.Outside + ".dll")))
            {
                ExternalUserDirectoryBinTests.WriteDependency(parent, ExternalUserDirectoryBinTests.Outside + "Dep");
                ExternalUserDirectoryBinTests.WritePlugin(parent, ExternalUserDirectoryBinTests.Outside, ExternalUserDirectoryBinTests.Outside + "Dep");
            }

            //  **絶対パスの名前**（区切りは `/`。Unix では `/tmp/x` の形になる）。
            assemblyName = assemblyName.Replace("{parent}", parent.Replace('\\', '/'));

            Assert.Throws<InvalidOperationException>(() =>
                ExternalUserDirectory.Create("Probe643.Dir, " + assemblyName, this._bin));
        }

        /// <summary>bin の DLL でも、IExternalUserDirectory を実装していない型は作らない</summary>
        [Fact]
        [Basis("設計：ExternalUserDirectory.Create の remarks / #595 / #643")]
        public void binのDLLでも実装していない型は作らない()
        {
            string dependency = "MpasExtDirDep" + Guid.NewGuid().ToString("N");

            ExternalUserDirectoryBinTests.WriteDependency(this._bin, dependency);

            Assert.Throws<InvalidOperationException>(() =>
                ExternalUserDirectory.Create("Probe643.Dep, " + dependency, this._bin));
        }

        #region DLL を作る

        /// <summary>依存の DLL（`Probe643.Dep.Name()` が "dep643" を返す）を書く</summary>
        /// <param name="directory">フォルダ</param>
        /// <param name="name">アセンブリ名</param>
        private static void WriteDependency(string directory, string name)
        {
            PersistedAssemblyBuilder ab = new PersistedAssemblyBuilder(new AssemblyName(name), typeof(object).Assembly);
            ModuleBuilder mb = ab.DefineDynamicModule(name);
            TypeBuilder tb = mb.DefineType("Probe643.Dep", TypeAttributes.Public | TypeAttributes.Class);

            MethodBuilder m = tb.DefineMethod("Name", MethodAttributes.Public | MethodAttributes.Static, typeof(string), Type.EmptyTypes);
            ILGenerator il = m.GetILGenerator();
            il.Emit(OpCodes.Ldstr, "dep643");
            il.Emit(OpCodes.Ret);

            tb.CreateType();
            ab.Save(Path.Combine(directory, name + ".dll"));
        }

        /// <summary>実装の DLL（`Probe643.Dir`。CheckPassword は依存の `Dep.Name()` と比べる）を書く</summary>
        /// <param name="directory">フォルダ</param>
        /// <param name="name">アセンブリ名</param>
        /// <param name="dependency">依存のアセンブリ名（同じフォルダに在る）</param>
        private static void WritePlugin(string directory, string name, string dependency)
        {
            //  **依存の型は、使い捨ての文脈に読んで、参照の情報だけを取る**（既定の文脈には読まない。読むと、依存を引けるかを測れない）。
            System.Runtime.Loader.AssemblyLoadContext scratch = new System.Runtime.Loader.AssemblyLoadContext("mpas643-scratch", isCollectible: true);
            MethodInfo depName;

            using (FileStream fs = File.OpenRead(Path.Combine(directory, dependency + ".dll")))
            {
                depName = scratch.LoadFromStream(fs).GetType("Probe643.Dep").GetMethod("Name");
            }

            PersistedAssemblyBuilder ab = new PersistedAssemblyBuilder(new AssemblyName(name), typeof(object).Assembly);
            ModuleBuilder mb = ab.DefineDynamicModule(name);
            TypeBuilder tb = mb.DefineType("Probe643.Dir", TypeAttributes.Public | TypeAttributes.Class, typeof(object), new[] { typeof(IExternalUserDirectory) });
            tb.DefineDefaultConstructor(MethodAttributes.Public);

            const MethodAttributes impl = MethodAttributes.Public | MethodAttributes.Virtual | MethodAttributes.Final | MethodAttributes.HideBySig | MethodAttributes.NewSlot;

            foreach (string find in new[] { "FindById", "FindByName", "FindByEmail" })
            {
                MethodBuilder m = tb.DefineMethod(find, impl, typeof(ExternalUser), new[] { typeof(string) });
                ILGenerator il = m.GetILGenerator();
                il.Emit(OpCodes.Ldnull);
                il.Emit(OpCodes.Ret);
                tb.DefineMethodOverride(m, typeof(IExternalUserDirectory).GetMethod(find));
            }

            MethodBuilder check = tb.DefineMethod("CheckPassword", impl, typeof(bool), new[] { typeof(ExternalUser), typeof(string) });
            ILGenerator ilc = check.GetILGenerator();
            ilc.Emit(OpCodes.Call, depName);
            ilc.Emit(OpCodes.Ldarg_2);
            ilc.Emit(OpCodes.Call, typeof(string).GetMethod("op_Equality", new[] { typeof(string), typeof(string) }));
            ilc.Emit(OpCodes.Ret);
            tb.DefineMethodOverride(check, typeof(IExternalUserDirectory).GetMethod("CheckPassword"));

            tb.CreateType();
            ab.Save(Path.Combine(directory, name + ".dll"));

            scratch.Unload();
        }

        #endregion
    }
}
