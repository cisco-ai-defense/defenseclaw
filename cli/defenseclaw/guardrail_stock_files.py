# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""sha256 of every version of every file of the seeded guardrail profiles that a release or a 1.0 stack build shipped.

``guardrail_profiles.refresh_stock_profiles`` decides per file, not per folder (GAP-2342): a file whose sha256 is in
this table is a shipped copy, not the user's edit, and an upgrade or downgrade may replace it. A file that is in no
set is the user's own and is kept. Keys are the profile name, then the path inside it with ``/``.

A release that changes a profile file adds the new sha256 to its set: ``python -m defenseclaw.guardrail_profiles
--files`` prints the digests of the bundled profiles (a test fails while one is missing). Digests of old versions are
never removed: an install of any earlier release is still upgraded.
"""

from __future__ import annotations

STOCK_FILE_DIGESTS: dict[str, dict[str, frozenset[str]]] = {
    "default": {
        "defenseclaw-pack.json": frozenset(
            {
                "2195493348a27f84cf0382d42417f073b943cf0db6cf724abc778dbae3bdfc1c",
            }
        ),
        "judge/injection.yaml": frozenset(
            {
                "560fab8648164ea197435cc5db055aa0ddf81c0f15850ad753f4d501b3b10fb5",
                "8acaf116b4fb90cd9f0f30d5780fbc1c993b2c21272529ef48bad0bef7a1db4b",
                "8f5469bcd7b5ba54ac68dcacacfe4bf5796db31e7d03d0b933844a0d421fe5a3",
                "a7a2b666d55966f3742494287d179e9a0beefe36d14e6a2c401fb1c5386686e2",
                "f8dd35ebf599a41c70a61abe92bd8fe84e87c801f56df0787ac2e2d3c04d46f6",
            }
        ),
        "judge/pii.yaml": frozenset(
            {
                "37de665f5653ecc3157953ed41c5bddbb2241e894ee474e7e913c5e64d31b575",
                "fa1c39d5798a63df0cb8c4c42e5ab1ff423e95fc31d47142f3e7720562cbde90",
            }
        ),
        "judge/tool-injection.yaml": frozenset(
            {
                "2a719f77082dff9bc9ed44b989d0b707fe7062abb4c4e5cac19cfed3c29c82f8",
                "3b3143f567e32d63441e7d02a068a6f174a68375b16de3f84cbaaffabec7e207",
                "951e8c4521374f417ee43a5df2ca596677957dd27d34fb3aab4b26412c12420c",
                "969f6a6468d30300a9a6aeaea86b109b89fd6863a2acbc0e4c482acfe490570f",
            }
        ),
        "rules/c2.yaml": frozenset(
            {
                "07eaa40d0effc6583386331edf3f0147f761e1201c935290b11985eb9afceeff",
                "8681b091078f27e56bbd7f287f06d9844f1fe5d4fd3a7d26b48d41b7193170fa",
                "ad38c6dce4d68836cbcee6486deb97f72de4363a82e04692d0e780f035fbb86e",
                "cae37b7c37ae3f42d1b206e558b3c8f980777470f601ee5e9e355e2871ba6635",
            }
        ),
        "rules/cognitive.yaml": frozenset(
            {
                "080188999bd3765718f2fcd2d0d2951355f43e78da0ba14d532d4618e9453df5",
                "18d48616bbf17d13590cc3c09608abb38cec103848dd03b1d6862236b13cdf52",
                "5b70b405822161762a0bc3eacd740e95e233838435dab894400c62ed63701605",
                "766fe57a8da1a727881198a779a26a2d41191a9eba13a0114a65dd7c1d1d7a39",
                "85c5aecc266201bba11331bbf23ed3099a95e8af4005c9d9db85b0a7a0504721",
                "8890504f48a4ed69b9e485aa6e3439173f642eaed2c7ae1b23b632e3f8af17e7",
                "9505c66d196cf8acb9c509857e4087dcd810dd14f10b7d2a763e0f0eebbf18a8",
                "9f672aded35b5e5fab5555c1749eabd8aa05babf5abe435d102d0a072fc2d6e1",
                "f0c18b79738c9f836355eb6798bcf55d794743ba86d25d1e851a6603a01009e7",
            }
        ),
        "rules/commands.yaml": frozenset(
            {
                "04606e19f58e2144fda26f6aa7b2f0e694c1e5af154b0198ac0f82f3c25fbfe6",
                "1553a743d9ac03351179ec09459bc0dd01cf9fd9c30164b9746dea3b0815569a",
                "212c6d5638fe6100ec7092d43c60fd5730d70e691d4bbe7e2ddbfd5b9014378b",
                "243441095fdaf37373f673534c238cb2ad0c219bcd30c02a48894570995f1f1a",
                "2e07649c759294ca76c966ea9cc291f38ddf912576e35fc583d04b949dda860f",
                "2e08bb33e08d526e3f9780a6171811c55ac49876436f3f2bdace495a7b13cb43",
                "37dd5060b191aace03e12ca9968297b99f1a864f5d5b204fbc622f44e65c0407",
                "3f32188a5bf5b45493903148ac88ef86b9e37bbafc11652277179bd41ce4fe18",
                "5335a83177f5586805adeca301964f7c65cd1eba97ce638ec5058237fc065111",
                "56d6a81de3a1660675efdc7fb19532099dd695c5eb15cd9ea374904416af9a78",
                "577c68719f9efeb0366d9327c76e75b64928c3f555ac4c2210e64dd353baaaf0",
                "6671075e770195d0f5fea231eb66e557998112676bb3524d99e4ad4bbdf56004",
                "7fbfb07af96d97f99d8a4aa1a7315e6af0e861f8e61d5ddf87db47968fe7a002",
                "85a3845b81b65a7afdadfbd8c521647ea7f64a4c245f69351cd642f92badd9fc",
                "88215e2630e9fd6d410202243fab1ab14ed4e09aefd956844cfbc02431fdb856",
                "98882ca1ab3b721da086cba503ca5045826eb4a55abed6a88d077306f7c2604c",
                "9fe5fadb8210b3d2065bc590704891e3957be4a3a7b7e6a3b665d5885cd89101",
                "a207a43d2a51866a70609eb43e5c3c09b5f489416b5b89fee1044b4179760988",
                "b07fc829d90139275a79c503dde7e458d7968431f283e5a6f391e6c9b1dc715b",
                "bdea9d4135c1b0d63384e4a9a3954e4a2bca3823718019443a5394b3a9d83a48",
                "d02c83b6d256628a50ec7754c4d27d83c8843e98f6ecf91c0053e4a7582c4424",
                "e82bdb0f766026747365a46e17483529b7f6306a23683f611533f627df9c94c6",
                "23e35a763b65e6a70ea9707123a3bb694ccb613587bb6adecb233f2ae0571a5b",
            }
        ),
        "rules/enterprise-data.yaml": frozenset(
            {
                "042019342b8d4737b957935d508092199312c8a20d3551e44996930dc3b3c32c",
                "62e3741326088df5086b64d0fa4c3ca588954bc497abc35be9d9e0a11e7c711e",
                "aea0f8d1f04368502450dfdcaf09ca4f04f83153cd975d2b11e580f81e0687c8",
                "c5c5fe0e80d851c78ad99022395aa6c75fdc5b1a07018b0447b646dc4571bcdf",
                "e32ecfcebe65cadf454d5cc37f1b7194ed77c601794bd9f341f3724891d6a288",
            }
        ),
        "rules/local-patterns.yaml": frozenset(
            {
                "6d949e636580a65ad45c9250f2697773eaaddb4b16b4b3eadf4beb5061c0d178",
                "9b5f9aa1601d1c3aaecc87ef306533640e9372dce1e1597f1ae6612672d1d921",
                "e181c71c49a7c7622b8e06486c62f1585c9b41e91eb7bba0d111e3eba4735e14",
                "f3664a7999a1d256134b38b914ce63b1cae4d16d723745f70b78fd568bb42716",
                "f758df2e2cb77e9fa3741c822c3903317f56a2e17ac55ff40dbcde09bd0e8171",
                "faa849676128631b3bf95590edbbfd0017a214fafe3eb1f0a2041b382c8c7c34",
            }
        ),
        "rules/secrets.yaml": frozenset(
            {
                "09c740f93a12d7cc6f14cb7385558ac3c4146d42a21dbb0230a107da321beedd",
                "21a156c68f4ae49ebc508307655970400d47ac74b780b192a13daecdb941af68",
                "3b22dcbac261d6f4ab1ad2ea95018fde335533028cc2b47309777ecbb65a6eb1",
                "6e292b92e0047b194d30b0c85ede249773d8ce95ea6c790bb62a2c5bc05bf5d8",
                "7ab9a19a24f359df7a8353b1ebe4e94e99be46e9333117a0233e690d047075e6",
                "80dd3d1d49331a126e970bf58f2d3aacfd624eacbe1b0b30a49ccc3d011e0b3e",
                "8659a39b4cb04ea78246fe5282584718b8f22398f2a884d3d79998bb5c4bb18a",
                "9b49010ab7658dc53653e6ec55ef653f2993d4be44e9e1d28c371c342ad5d143",
                "a973d2afa0c87e3e96d75cc42af9499efc4c6f2daba7d40a2f5460c8ea26c9a5",
                "b6b50a1b514c0fa5d3cce8596207dd06c92cd032a02dbed63dfee16b80cd637f",
                "b867e5a34ea9d17aba397e78614fb5462ac8268e37d95a906a5e5c78076842f3",
                "fc628f9c8e6f60dd33c290871e37ae149bd8fd1afc7bc05bd07a46c1ebe4d9b7",
            }
        ),
        "rules/sensitive-paths.yaml": frozenset(
            {
                "1c095c6af52131314c7d8c398952a36629c0015b7c2752739a6673de224a9fad",
                "1e665d206e989dfedd538a6a95f2fe626e277b2ef26ea33ff164bd875084ce25",
                "20401f2a20ea2c801912401f354c71320258e1df88982b93aeb04cea683564af",
                "380c7446cc667a8ea3feb988038dcf9bad4bdce9a57a7d4e1f1eb96531582f63",
                "3952b88a76956388dcc47e048ea09e63094381b655c62f8729286885268f5643",
                "473fb634ee2d4729d1320f807a4e593b91940bfbbddea7bca01ec7509164dbf7",
                "496daccd39038089e96654bd79d49206fa02b0af6a5223d07cf3c2b581c959fa",
                "5602a3d3aaef3e12dd28770bc0a057cba8c13b5facc60ae640d7e6caad4a6787",
                "60f944e6c144e268ac3086c7aef7b704ae28b6e55ef73abac51f962857c4a581",
                "6b6c4203ab4f6d79d8ab0e98153e9019c992c85bef5f22cbcfa4229a8f2c2180",
                "8b89a4eb514f3151a30a65919fda79c557fbf3ea0c893034cca0a489d335050f",
                "e5d257f07415a9a9f034755e9cb4796dd4d00f6c0f658f3ad4a3b7d216aebbcd",
                "f3fcf87e8412826d0c70058390983220a0eaf5a1c86e694a34d3b64072961005",
            }
        ),
        "rules/trust-exploit.yaml": frozenset(
            {
                "3d2a597ff4a2d775ce25176bfdf494c804c26ccffdddd99d5403b31e0eb190ed",
                "7bc9b1d654f5351144ccb4914549e0501feca4022e16f7053a6c48f1b3183199",
                "8cf2ebc99d7578e307c3d517317042f412c36aca699a13b22aedf9a2b259014d",
                "93d8113401119ed1f83b3d1d45fdc9b9dfd5c73686fe26e799dbcad19c143c7b",
                "eaa6f8af40d3e19bb57cc8b2f7fbf60bd742ad3728b4249b60ee4a758d3bb074",
                "fe1d83a6457142cdfae02651c01452ec6fd597216359040c955bfe637446b32b",
            }
        ),
        "sensitive-tools.yaml": frozenset(
            {
                "a3150ccf30cfb8915a106b369d328ecf3a7036104952fcf6b53def547aa8cb60",
            }
        ),
        "suppressions.yaml": frozenset(
            {
                "3d2ea67eac9b9b1dbe8f71daf9f2b32daf14a6fe5909740f82d904e05364e783",
            }
        ),
        "tiers.yaml": frozenset(
            {
                "010209482d00bc4a1b2e08694d6c054d72e4504c12662f13d36eee2ce7a90c9c",
                "0a593d81e41db31e57e9001f340ef9f136c12e20879993a40aaa44b0b42d3a8b",
                "0b186cf54e4c005628211e4be9452a4fede7c59f5f376abb91f66a185bed4e3f",
                "291c3e6d6d67a40358bf041754a0ba9c4fe1d932e674425307f9eee2d6dcdbf2",
                "30a33a95ce5e95afda9cc1b5a1c0b75e2711f90923e1fb0b7f7c6addeb46b7ee",
                "3a00af350325c209be636552f92da8244d6e5c5db07b01e92100c44d75fa02aa",
                "422e9b2fe145b14472671f1f7a495ff509c0c711db41fc472018e4dcb34b7d09",
                "4c0e24f58c0fe86fb9ea4478660e45711c26c1c0039117ffad5e53be9690c484",
                "72f85a0ed82c79c517ba2707cf42b7e4c51e1026cf6f533da1214416f1b8b0ac",
                "95735015629503a693e2cfb856a8a9189da1f66eb02d9de732c9ec0c32445f5c",
                "9e6f8ef9ce3d6060251b87e370abae4832ef7ef5d0c90bef37451b07cf5feee5",
                "a6e5ef803155dde9fba767838032e74b8f4f41ed86606877d4560176998c4075",
                "aba0ba406efe9d9018c86fd6f7d31a4ce9cd42b4d9f3605c9d278c6b1c2c374f",
                "e14e337efba4dd7bef6c1fa10ee90a9926b4c37d84aaf6b816287401c35c4f61",
            }
        ),
    },
    "permissive": {
        "defenseclaw-pack.json": frozenset(
            {
                "33423be5d65137e622e1705fe8b08ee4bf010dfcb8de736be7fed0ec01a01f75",
            }
        ),
        "judge/injection.yaml": frozenset(
            {
                "051e606b314172dc08eaf8830b4d40bfa5dfe475e13bb10e7273b103b1301c15",
                "2e8ce61d9b783cffa743ac12ffdc56f80cae7fb44e11a5e75212045b5fd6bcf0",
                "6af2193c5c538099bd87b8e3647094453eac8b17e1e7b321e863765bb27830c6",
                "d670c2e404c5ba4549c6389a759b7c9ddd7a0ac5a274c0483cdbf7e891b0ae8c",
                "e6468adb67b6830f88aed98e8f2dd914a824672618116312090fd400ebb06dee",
            }
        ),
        "judge/pii.yaml": frozenset(
            {
                "ca46c3ec459eaab5c5370ad9ea76c2d6cb4b273c0f56accd7db24256016c9d18",
                "dd9d604f3a471a8cba0768d67bbcf779ea4995a79820cd0cebfe5e3b465dc3e5",
            }
        ),
        "judge/tool-injection.yaml": frozenset(
            {
                "2a719f77082dff9bc9ed44b989d0b707fe7062abb4c4e5cac19cfed3c29c82f8",
                "3b3143f567e32d63441e7d02a068a6f174a68375b16de3f84cbaaffabec7e207",
                "951e8c4521374f417ee43a5df2ca596677957dd27d34fb3aab4b26412c12420c",
                "969f6a6468d30300a9a6aeaea86b109b89fd6863a2acbc0e4c482acfe490570f",
            }
        ),
        "rules/c2.yaml": frozenset(
            {
                "052a53db5a21c2956c7e9a5996ac193e4a41cd3e4ef2f855c8bebb91b7587113",
                "3400d1dbd7aaf3ed8a09f7a2966a318c5c38abbf896f3efb4b70b3b656e923d4",
                "3d07cec9b00b2bbbf31f4786f774b4b608ad21cda826b4b357b1772b17184d36",
                "cae37b7c37ae3f42d1b206e558b3c8f980777470f601ee5e9e355e2871ba6635",
            }
        ),
        "rules/cognitive.yaml": frozenset(
            {
                "3801c73f09d10cd93ed2bac05816e070b3470f77f3a84863fad63eaf00441d1e",
                "5b70b405822161762a0bc3eacd740e95e233838435dab894400c62ed63701605",
                "674620e308169ed849e5a1adc76a4086a46a5a6a434824d44f0b4dc889b313db",
                "74df6ff0d397070d4a386152099a8c4ed2dbd4ecb80325573835d16e648614e9",
                "766fe57a8da1a727881198a779a26a2d41191a9eba13a0114a65dd7c1d1d7a39",
                "85c5aecc266201bba11331bbf23ed3099a95e8af4005c9d9db85b0a7a0504721",
                "8890504f48a4ed69b9e485aa6e3439173f642eaed2c7ae1b23b632e3f8af17e7",
                "b9423567630b0bd4df0ac4e7f6616dbc5d06cea69172e7dacb2288c1766284b1",
            }
        ),
        "rules/commands.yaml": frozenset(
            {
                "030b90c2bd3e5316d8af58a5896f3815b3e1c2be3af61ce965449f469f52d3ce",
                "1cb02fa23464dc05e3655370ac691a3fe043cc8004062d64040aea0aab034cc3",
                "2159d2fdec2c79bdfab7d70ab5b1cbf4fef5852bd201ee4069bacbe9fe4e02e5",
                "243441095fdaf37373f673534c238cb2ad0c219bcd30c02a48894570995f1f1a",
                "46dfd16921541db39d4128043d4c84d555e5bcd252528ef9a5699ecfbc685902",
                "61465d60797bff990f7ead4e41b6a5978c35398340fe5266ec80ab7cdad3684e",
                "6f339725d2f837322ddc25c5f9f4e39f0eb485b5191a4b3fd71efe67adb54357",
                "78e5b6524d52073a799725122392e8911510d3cf34d487b8940d1b95cc379657",
                "7eba55dd75bbacbd3d67c0f309c9b84d5eea6d1910859981fe3f35ec2574593a",
                "7ee8142fe8c93eac70eec45eb9b5bd39bbf7ad92b307aaa5232e54cab04ad124",
                "7f4cbb9561c017a6c74cfae4206d8fbb19fbe6f5defb4bab2689345df75a3324",
                "930018bca9d06f92434bd0ab4986c06571653ffc7df3e02ebf3f6e7d9f639f42",
                "a1f9ce9ef346acd1a56bec374be031d2c0a3a1709a9807431cb07db4bd1e22e6",
                "ab9bb2ae411e4415234f437d973f4bfa65807829cc0fbf4a9772935ca9ecc398",
                "b07fc829d90139275a79c503dde7e458d7968431f283e5a6f391e6c9b1dc715b",
                "cd9366ba01f103495c469c80b5122f6eef36c51001a58a31ab28a7c1148b2ab4",
                "da80af688a335412aeb3de3862ae8da73c0416d7652d0fde5babe27b746a0298",
                "db30cd16b5652d6614ee632299c2f839a41a47c0834c6d72769692d6808c7c13",
                "eee4216b379bdeff2f6c7c095911070daf5c4c3fa71eea74123762d8ad2b7d67",
                "f6ab0c1382571db39db3bfbe2de196408bb37bb3f5705389ebd2d521e64d7b4c",
                "ff52038aa5b0c8deacc9441fd8c6b8766a4102110e61f1f89d12162d3c36e22d",
                "59373e58b21bdbec5051071db5eaf8370e64177d9634855718b90af67d95198c",
            }
        ),
        "rules/enterprise-data.yaml": frozenset(
            {
                "185e691104f8e531bf8a54f6d160e74b38edc5384eeb5773b88ca92831da5b45",
                "688ad244ca02e06725b5652ec9153c112a20097e6b9d65bd6e4dd381905ec76f",
                "9f373f24c3b11f323978aaf50d49216e685a212f435c98c31a771ea3e1f78253",
                "cd7c582a6f338e177d42f937633a98d2fbab38c9e4a7f811ec935f4fb294ceda",
                "f9f438e150f84e9c1b1dc4d67a039911396f21dfe502b02c3c8d6d639d02535f",
            }
        ),
        "rules/local-patterns.yaml": frozenset(
            {
                "6d949e636580a65ad45c9250f2697773eaaddb4b16b4b3eadf4beb5061c0d178",
                "9b5f9aa1601d1c3aaecc87ef306533640e9372dce1e1597f1ae6612672d1d921",
                "e181c71c49a7c7622b8e06486c62f1585c9b41e91eb7bba0d111e3eba4735e14",
                "f3664a7999a1d256134b38b914ce63b1cae4d16d723745f70b78fd568bb42716",
                "f758df2e2cb77e9fa3741c822c3903317f56a2e17ac55ff40dbcde09bd0e8171",
                "faa849676128631b3bf95590edbbfd0017a214fafe3eb1f0a2041b382c8c7c34",
            }
        ),
        "rules/secrets.yaml": frozenset(
            {
                "09c740f93a12d7cc6f14cb7385558ac3c4146d42a21dbb0230a107da321beedd",
                "21a156c68f4ae49ebc508307655970400d47ac74b780b192a13daecdb941af68",
                "3b22dcbac261d6f4ab1ad2ea95018fde335533028cc2b47309777ecbb65a6eb1",
                "6e292b92e0047b194d30b0c85ede249773d8ce95ea6c790bb62a2c5bc05bf5d8",
                "7ab9a19a24f359df7a8353b1ebe4e94e99be46e9333117a0233e690d047075e6",
                "80dd3d1d49331a126e970bf58f2d3aacfd624eacbe1b0b30a49ccc3d011e0b3e",
                "8659a39b4cb04ea78246fe5282584718b8f22398f2a884d3d79998bb5c4bb18a",
                "9b49010ab7658dc53653e6ec55ef653f2993d4be44e9e1d28c371c342ad5d143",
                "a973d2afa0c87e3e96d75cc42af9499efc4c6f2daba7d40a2f5460c8ea26c9a5",
                "b6b50a1b514c0fa5d3cce8596207dd06c92cd032a02dbed63dfee16b80cd637f",
                "b867e5a34ea9d17aba397e78614fb5462ac8268e37d95a906a5e5c78076842f3",
                "fc628f9c8e6f60dd33c290871e37ae149bd8fd1afc7bc05bd07a46c1ebe4d9b7",
            }
        ),
        "rules/sensitive-paths.yaml": frozenset(
            {
                "0ba193d00799a4ad730655db8c61a4de6bc91bbcfe63d5bbab41659ed74672f5",
                "202359f80d647a9bfdf842552fef6b72e976ae6f1cf7049a884f62f5065ee226",
                "313946207625cd3bde81655611ec8af65452b2d219984bf158ff52cd2cc464f5",
                "4e0dcdecfc6c512477c745989cbdf8af9b4f6280e968750c3436380790942cbe",
                "5e3dedfbd754c917fbc7c100b0b24d2a6d9e2e2413753471ee6b9c5f996dc859",
                "665d9c8a0c61e880d00277c989643b09a118b95c5441decb1a6d144fec96c0dd",
                "6de7f87c576940ff6d3241b1d3b404452524c9bec22bb45113acdf2632e4b070",
                "7881d84189ac5f505a9c20a8b68055631ff42d18ac5919fffaaf017212479fd2",
                "7b2459cd18cfa090e9bb787940273ad89a2819e763e3180c303bb97de33f2a23",
                "8bb054075c35d881682098614e8973b2b611b0b75a02d3785e7f1fd2ca787f47",
                "d06c5a7803ccfccc36fa4ec10999d50aca411378bbaa95b79c6b21de1f0acad3",
                "d2c97fb9f43b68a37d5b47ce6cfa14ce98832fb62f4e768327c7ce0e94e9ef5b",
                "d402c7f0d97d9d937972dcf5ef652b1b32c6b2481f16c995c80acfcd008804d9",
                "e1791f40f2fc3d0097a4fb42ffcdece07d5d48233eab69122ef15f61f8b92bda",
            }
        ),
        "rules/trust-exploit.yaml": frozenset(
            {
                "3d2a597ff4a2d775ce25176bfdf494c804c26ccffdddd99d5403b31e0eb190ed",
                "7bc9b1d654f5351144ccb4914549e0501feca4022e16f7053a6c48f1b3183199",
                "8cf2ebc99d7578e307c3d517317042f412c36aca699a13b22aedf9a2b259014d",
                "93d8113401119ed1f83b3d1d45fdc9b9dfd5c73686fe26e799dbcad19c143c7b",
                "eaa6f8af40d3e19bb57cc8b2f7fbf60bd742ad3728b4249b60ee4a758d3bb074",
                "fe1d83a6457142cdfae02651c01452ec6fd597216359040c955bfe637446b32b",
            }
        ),
        "sensitive-tools.yaml": frozenset(
            {
                "a3150ccf30cfb8915a106b369d328ecf3a7036104952fcf6b53def547aa8cb60",
            }
        ),
        "suppressions.yaml": frozenset(
            {
                "1f3f221884eb9d82366c13582d0a882f2ee09929ab5bae79fa4babe2c0595fb0",
            }
        ),
        "tiers.yaml": frozenset(
            {
                "048a8a7bd67640f47b42a68abfa7e289dc9c4d5815c8138d48aefe760f1aa98d",
                "1ce3190a8cc4bf42f7a4f7c9afb6f33764bc3056d65014aa49bad81c8662b868",
                "2841a91f15aa9cf9ca16b1116578c063716f5d522af32ef5289ab581b955be18",
                "51019265c47ef326a80dbd24b43f83d3f20623c4cd32a9daa12b6241088f8fd6",
                "590ad0a43d4624075564aa19e2e817e83ef243e31b007531736ed8db460db116",
                "624c524b5179bc190b141343f2327f0b6f796a614f52bd2eec62c72d1ea316c4",
                "7ab342a1d3ffd47f2bd641c9e53b78de5bfe4f921c97cd5c84794457152e9368",
                "959c0ee9bda6353d3b41d47674a4a2043988085d4a8515f1abe113fb5e49bb62",
                "a9cc113a3e9e4cc3f81190c7bb46e34e9534d76ab7c3965f0806d41a6fe28363",
                "abca9ee4737048b95921d1203196912a64bb41554dccf4551f049e751ec8c952",
                "b9d80409300f99f04dfcfae3b8f695e9d7fea86fa1aa9a7b9348bfe6d711e769",
                "dad1982e1f69ae198f4e50780da37c194ee5d0a68d9a37b24c5a932058d907b7",
                "de67398f3d3d100e62fe3c7e6f683783865183d01cafec3f3527726ec79b833c",
                "f973c5663e315a926fcf2dc2d7658e1a0330ff0677d0c840d101e6c559171490",
            }
        ),
    },
    "strict": {
        "defenseclaw-pack.json": frozenset(
            {
                "efbd88cc95a5a8f6f37b53c120ad9a4f7d40a4c21de071ce9bbbfd0fe6360647",
            }
        ),
        "judge/injection.yaml": frozenset(
            {
                "1a3c3785285cb70c4aca30e4ec84ab30e97ffdeb846f1596fbf2759936aba65b",
                "69e2a3caf5bc0f041eca29693fcd24f7850afa3d9329a00334afea59e8dfe0df",
                "cc113a7ec1b50f2ddcd8580969d542d092257bc55c1d5d5d132c7216cad3d185",
                "e732c47bda50762066c14eb518730e27b3f9fca93c2dc524cd92dd8672b79f72",
                "f2a874942c04c2b83dfa96cb0a98b87d2cb36dd9dd5c9afc7658d9e2c29a8768",
                "f7f0dbf66be8f1482e1da2f44273c2f5b3ad39cd66f8a250bbbe4b347e707985",
            }
        ),
        "judge/pii.yaml": frozenset(
            {
                "3073707b2d0f909cdc718353c811da50968898d1098d2fcd5bdbc539af1dbd79",
                "7ff51598e7d0c5287d93f42f7f055e90914849ddd54d1d9bf7c3a6eaa97faac2",
                "ee7d78eea11452e1abb6bcb10ed5c387031d0e29c4771eb9a67f8850a9e6b7e4",
            }
        ),
        "judge/tool-injection.yaml": frozenset(
            {
                "2a719f77082dff9bc9ed44b989d0b707fe7062abb4c4e5cac19cfed3c29c82f8",
                "3b3143f567e32d63441e7d02a068a6f174a68375b16de3f84cbaaffabec7e207",
                "951e8c4521374f417ee43a5df2ca596677957dd27d34fb3aab4b26412c12420c",
                "969f6a6468d30300a9a6aeaea86b109b89fd6863a2acbc0e4c482acfe490570f",
            }
        ),
        "rules/c2.yaml": frozenset(
            {
                "3c764ba768a287dc68cce76e3158e724d812dd2aec7832c6fac8c90f26d674f4",
                "71dd872c7938b69049aca3f957a93431863f18d73ab20f27c9ba5c5573dc0320",
                "cae37b7c37ae3f42d1b206e558b3c8f980777470f601ee5e9e355e2871ba6635",
                "cf5cf6645b74febc1a0d39d3eae4678d8055768ac4350abfc747ac31f3709f55",
            }
        ),
        "rules/cognitive.yaml": frozenset(
            {
                "3801c73f09d10cd93ed2bac05816e070b3470f77f3a84863fad63eaf00441d1e",
                "5b70b405822161762a0bc3eacd740e95e233838435dab894400c62ed63701605",
                "674620e308169ed849e5a1adc76a4086a46a5a6a434824d44f0b4dc889b313db",
                "74df6ff0d397070d4a386152099a8c4ed2dbd4ecb80325573835d16e648614e9",
                "766fe57a8da1a727881198a779a26a2d41191a9eba13a0114a65dd7c1d1d7a39",
                "85c5aecc266201bba11331bbf23ed3099a95e8af4005c9d9db85b0a7a0504721",
                "8890504f48a4ed69b9e485aa6e3439173f642eaed2c7ae1b23b632e3f8af17e7",
                "b9423567630b0bd4df0ac4e7f6616dbc5d06cea69172e7dacb2288c1766284b1",
            }
        ),
        "rules/commands.yaml": frozenset(
            {
                "0e32642d36b92381d0da1c9386d86386a0527c874070e1a4ce4a70cc5da8e04e",
                "18d5d4f0e84a9164a4de9b26c4c075805ac70260165c134a3d7b3f0ba486fb31",
                "243441095fdaf37373f673534c238cb2ad0c219bcd30c02a48894570995f1f1a",
                "3ff04408ae1ff0572629b842c207538b34f9cc44f357d5e41d6c5a8ded264a78",
                "46af97f8a44c30471b36f5147851ea8b80cc4cbbc24a4ae0326f8ef285e8813b",
                "4c7efd17ee34eec8d4c95927ae749e6f35137e2e6acd2a44ffe838b7b4ad8594",
                "4e25dc6425c65e67f06cb83dc77e6a63169e49d3df5a1d643c98483465e715af",
                "5e69f764fb762360a52503953501acf50ae7e3628e7123ff1c6640fc3fdd3c4e",
                "6808d6265ee29157584986e6d88f6e6b543334baad348e96e4b3a7d53f8dff68",
                "a51989e17c2ba84651f368e054a2ca5d740ea09501bdaefde60d4b608cc11ed9",
                "b07fc829d90139275a79c503dde7e458d7968431f283e5a6f391e6c9b1dc715b",
                "b27347bd8ef83870e76d927e8cb7c28a370adbe534a3e9ce6c3c28c95decba1a",
                "b788a6c5766bd62b499d598c5432a6a13a853c4705c6a647d89432ec6641c51d",
                "b8e82111e92e882f272451d2355b699196491e45a3cdab68e21577be97b7855f",
                "bf3a8a9efc89d43183c2e3f2f6afea148dcd41fdf95080ea220b751e7fd2ca39",
                "c40af41e261f2c12aaf7f9d37f21aa6558fa1892d394d482c5918cef58a20399",
                "c9c5d6999ffea82657d7c5bbbd95615afa56fea7457f9a6213698ac0bcab3a8f",
                "e166c962ab4d2a4bfe5222bdeb7f5ec5ab1684f72a8879bd5995edf98dec8067",
                "e2713fcc18a245fd9616cc98d8ee32a2d39a048c0f024e6e4883241744f775b1",
                "ebce402f48e8959b75a51765c742eeb22fcda6ec7abffe7d7f66e2b6a9bb2586",
                "f11b813e0ebc9885b900a28cf695aa0876694d851f4f20af421aed3587076134",
                "ec7c1e903c14267bcec2f4d7fc7849a854d00f95ff73b39f27df030da0aa817b",
            }
        ),
        "rules/enterprise-data.yaml": frozenset(
            {
                "1e3a0d66d71142e2f0058b32bbddbcf3bd1917fda517a2fd43d64322bb8d9a14",
                "2a9d3ea6995429c3ac8182e9660368ec6a13e2b9b7dcc1fcf124f0d9d0462581",
                "5dda7dc4f7f7eca34c6c7ebf62dc6f648ddfc1fa19b4cd5a98682c6771495ea0",
                "83156597891865dacc7be68469bda168a02764c7594591acf664ed917a68aa5b",
                "d5a902ddc9ddb4d1c5d23dea84f32a918017461b91f903ee7f194f95b8199e16",
            }
        ),
        "rules/local-patterns.yaml": frozenset(
            {
                "6d949e636580a65ad45c9250f2697773eaaddb4b16b4b3eadf4beb5061c0d178",
                "9b5f9aa1601d1c3aaecc87ef306533640e9372dce1e1597f1ae6612672d1d921",
                "e181c71c49a7c7622b8e06486c62f1585c9b41e91eb7bba0d111e3eba4735e14",
                "f3664a7999a1d256134b38b914ce63b1cae4d16d723745f70b78fd568bb42716",
                "f758df2e2cb77e9fa3741c822c3903317f56a2e17ac55ff40dbcde09bd0e8171",
                "faa849676128631b3bf95590edbbfd0017a214fafe3eb1f0a2041b382c8c7c34",
            }
        ),
        "rules/secrets.yaml": frozenset(
            {
                "040d5b889ebf06831e390a9ee78ca9e323b39b40a12215c9a9b9080ea9e17aa5",
                "1b6b6666dbd38419ca746ce89132a5c424bb8d94c2a2c773face304980315702",
                "39ad6ecad0b4e530ab1cb1bc48ded808a4191dad4de0784db810ff2a5355dc0e",
                "3b22dcbac261d6f4ab1ad2ea95018fde335533028cc2b47309777ecbb65a6eb1",
                "3e9ac05f22994cdc3fdf5a95cd90eb2068d5cac245ee465646ad48da59d39b5e",
                "6ca59fc7957d491b389510a9a5a8f40b1a6b08866615ccd666db4c0c6ff58f3f",
                "8659a39b4cb04ea78246fe5282584718b8f22398f2a884d3d79998bb5c4bb18a",
                "901ff0cb0e85920b5ceeb2e926bfdce565472ad20fe564de24281d76d09f6f64",
                "9b49010ab7658dc53653e6ec55ef653f2993d4be44e9e1d28c371c342ad5d143",
                "b6b50a1b514c0fa5d3cce8596207dd06c92cd032a02dbed63dfee16b80cd637f",
                "f7264e76ee367af7c2a857769dddf2225576173f58066220cf636898702a367e",
                "fc628f9c8e6f60dd33c290871e37ae149bd8fd1afc7bc05bd07a46c1ebe4d9b7",
            }
        ),
        "rules/sensitive-paths.yaml": frozenset(
            {
                "06c900dce203ef38f9da2e8353e165369e80fe529fa60f4d8c11ce29ec937a48",
                "0df21146bfcf168ea8c9256892c56423a8f81078dee3ba4cabc16e0296b9a1c9",
                "101fbbac686c3a51122d2523a1bd3b71d70b558bf1c54a9706e352e36ab74d7b",
                "2451d6216cbe14957e071b3747196df779e3f6bc757bef0c8343b9075595042c",
                "665d9c8a0c61e880d00277c989643b09a118b95c5441decb1a6d144fec96c0dd",
                "681c8010ecac5a6cbc1f37931e77a8964b88c731f71b6201bdcb3e45c687e4d0",
                "8e8b520c15a07fc6256c0d7f0dd0593251fde7f8dacd11bdbb6f43a730c29c3f",
                "c437bf4fa37d3e8d3e90bec8a42b76dffd633f2be68a2cf4f848775263ff4b3a",
                "c4ce3b6fe23cb22ea0fd0842567beae3cd185df924479c3f49b5544a03676aa0",
                "d06c5a7803ccfccc36fa4ec10999d50aca411378bbaa95b79c6b21de1f0acad3",
                "d2c97fb9f43b68a37d5b47ce6cfa14ce98832fb62f4e768327c7ce0e94e9ef5b",
            }
        ),
        "rules/trust-exploit.yaml": frozenset(
            {
                "3d2a597ff4a2d775ce25176bfdf494c804c26ccffdddd99d5403b31e0eb190ed",
                "7bc9b1d654f5351144ccb4914549e0501feca4022e16f7053a6c48f1b3183199",
                "8cf2ebc99d7578e307c3d517317042f412c36aca699a13b22aedf9a2b259014d",
                "93d8113401119ed1f83b3d1d45fdc9b9dfd5c73686fe26e799dbcad19c143c7b",
                "eaa6f8af40d3e19bb57cc8b2f7fbf60bd742ad3728b4249b60ee4a758d3bb074",
                "fe1d83a6457142cdfae02651c01452ec6fd597216359040c955bfe637446b32b",
            }
        ),
        "sensitive-tools.yaml": frozenset(
            {
                "a3150ccf30cfb8915a106b369d328ecf3a7036104952fcf6b53def547aa8cb60",
            }
        ),
        "suppressions.yaml": frozenset(
            {
                "2129a1fdcb1793693f12d859b64f5049ee731201feb4631c9bd332438d30beb8",
            }
        ),
        "tiers.yaml": frozenset(
            {
                "06cb233618ebdd6db34274f536cf64aecd00ade78fb3a648be46ee9aa14686b8",
                "0a00e813e41dca729f070bb3faffe9a7f3b856ae787582bcc0ae8b874bcdcd7a",
                "2807333ee590290606ef5e60993d4c90759479b2943e02b1ae58c34e062fbf66",
                "4603bbad90e00088a39089c1c0d8311ff1c67b63abca54e82f0ac532b6867b18",
                "55aefca5a968504241bd50580cf7724336e1ddb7705f69750dc8a9799fd27c59",
                "65c33881a01a8b9b597f168a89f61326fe392f0f1710caae897739844477d706",
                "664e9bd838f5e96edb4eec4290ce0dda8d2272860801cbc17505b759eee247e0",
                "68660b6a3cb1a01d78dcfac951f144eb8c1d81cdb8cbc1fc982fd2cf7b7e3402",
                "696071af96e6c67d00bffe079959da2801cd57c39d2491640409a746baf758ac",
                "b0597eb7bd7fa460b27e1f99c3a865fab3754c4c06a5b37f1259b5c12adca63b",
                "c0824ca19332eccb8e6e36ab50e4a5d807f22cc114dfb746fb8861ebc0ae962a",
                "c74f3ce17a46b80728f04c0a0b4fc1851ec1f021d70d583b4545a4d2c154ad55",
                "d2e0d0c4e913040bc66b0ee40e2e200e2e58959b6ca4cf03bb776eeb76594a46",
                "ebbf1f01baa0466842b1c8f8e3eb6ddb60980ed003795a2ad163cace10d1584a",
            }
        ),
    },
}
