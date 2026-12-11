# Windows Forensic Investigation Report

**Analyst:** Zeyad Hamdy (231003749) and Omar Darwish (231001056)  
**Report generated (UTC):** 2026-12-11 18:08:25  
**Agent model:** openai/gpt-oss-20b  
**Evidence folder:** `C:\Users\dell\Downloads\DC01-E01\KAPE_Out\F`

## 1. Executive summary

At 03:40:49 UTC a suspicious program COREUPDATER.EXE executed (F-001). Four minutes later, at 03:44:03 UTC, a Run entry (F-002) launched a PowerShell command that downloaded and executed code, establishing persistence. The attacker also used a removable USB device (F-004) at 05:08:58 UTC. These findings collectively demonstrate a malicious persistence and execution chain.

## 2. Evidence and integrity

The agent worked only on a read-only copy (`evidence_copy/`). 228 original files were hashed (SHA-256) before and after the analysis.

**Result: ALL HASHES MATCH - evidence unchanged**

| File | SHA-256 before | After matches |
|---|---|---|
| `$MFT` | `12415D3BECC94F13...` | yes |
| `Users\Admin\NTUSER.DAT` | `38268F36ACA98D44...` | yes |
| `Users\Admin\ntuser.dat.LOG1` | `E3B0C44298FC1C14...` | yes |
| `Users\Admin\ntuser.dat.LOG2` | `5F6FBD0373774B7A...` | yes |
| `Users\Admin\AppData\Local\Microsoft\Windows\UsrClass.dat` | `B862641938F1B399...` | yes |
| `Users\Admin\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG1` | `47DFA414911F03A9...` | yes |
| `Users\Administrator\NTUSER.DAT` | `F9E815C25182668C...` | yes |
| `Users\Administrator\ntuser.dat.LOG1` | `0AAF6C01494D2116...` | yes |
| `Users\Administrator\AppData\Local\Microsoft\Windows\UsrClass.dat` | `1E1692BB62F9981E...` | yes |
| `Users\Administrator\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG1` | `E781D465C509F1BE...` | yes |
| `Users\Default\NTUSER.DAT` | `85DB19D1A9E9DD2A...` | yes |
| `Users\Default\NTUSER.DAT.LOG1` | `F3198ED1F4CA75F6...` | yes |
| `Users\Default\NTUSER.DAT.LOG2` | `517EE9C0B3FE56F6...` | yes |
| `Users\mortysmith\NTUSER.DAT` | `FC40D527FC20E3E7...` | yes |
| `Users\mortysmith\AppData\Local\Microsoft\Windows\UsrClass.dat` | `E6980234912E2452...` | yes |
| `Users\mortysmith\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG1` | `8AA83BC4750ECD18...` | yes |
| `Users\ricksanchez\NTUSER.DAT` | `1D826D616B4FB132...` | yes |
| `Users\ricksanchez\ntuser.dat.LOG1` | `B6DF942BE7B83CE4...` | yes |
| `Users\ricksanchez\ntuser.dat.LOG2` | `8618FA03723D5B5B...` | yes |
| `Users\ricksanchez\AppData\Local\Microsoft\Windows\UsrClass.dat` | `428CB84D984A08BB...` | yes |
| `Users\ricksanchez\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG1` | `B1571DC58C590E44...` | yes |
| `Users\ricksanchez\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG2` | `AC9C26DD4E03B7CF...` | yes |
| `Windows\prefetch\AM_DELTA.EXE-78CA83B0.pf` | `FBE225C56E73ABE5...` | yes |
| `Windows\prefetch\APPLICATIONFRAMEHOST.EXE-8CE9A1EE.pf` | `421220E99B6EF60B...` | yes |
| `Windows\prefetch\AUDIODG.EXE-AB22E9A6.pf` | `DBC36FE3BA7594A0...` | yes |
| `Windows\prefetch\BACKGROUNDTASKHOST.EXE-0BC8566F.pf` | `1B970548F56ECB14...` | yes |
| `Windows\prefetch\BACKGROUNDTASKHOST.EXE-11E39F86.pf` | `30BD05A01B28C62A...` | yes |
| `Windows\prefetch\BACKGROUNDTASKHOST.EXE-616CC033.pf` | `A9138152DFD111BC...` | yes |
| `Windows\prefetch\BACKGROUNDTASKHOST.EXE-74EF8E2C.pf` | `D581F48B1C799BD4...` | yes |
| `Windows\prefetch\BACKGROUNDTASKHOST.EXE-AFDB9C9D.pf` | `5645CB4C21AB5818...` | yes |
| `Windows\prefetch\BACKGROUNDTASKHOST.EXE-C7D25CAC.pf` | `07450E5A54ADC2A2...` | yes |
| `Windows\prefetch\BACKGROUNDTASKHOST.EXE-C84D46ED.pf` | `CA150730410AFB2C...` | yes |
| `Windows\prefetch\BACKGROUNDTRANSFERHOST.EXE-621DBAF8.pf` | `D7207364B8A44FA6...` | yes |
| `Windows\prefetch\BACKGROUNDTRANSFERHOST.EXE-729FA41A.pf` | `F54D876F96498BB4...` | yes |
| `Windows\prefetch\BACKGROUNDTRANSFERHOST.EXE-F7F15BDD.pf` | `1A84157AB4C8196D...` | yes |
| `Windows\prefetch\BROWSER_BROKER.EXE-EEC8D935.pf` | `7A047E5D49A41B22...` | yes |
| `Windows\prefetch\BYTECODEGENERATOR.EXE-FB938A53.pf` | `1E9B7A7883C0360A...` | yes |
| `Windows\prefetch\CHXSMARTSCREEN.EXE-D6E6DEB7.pf` | `CB26A00FBC40F72E...` | yes |
| `Windows\prefetch\CMD.EXE-0BD30981.pf` | `7A1E5915C063B86F...` | yes |
| `Windows\prefetch\COMREG.EXE-B18E07FD.pf` | `A6495DE5EA778715...` | yes |
| `Windows\prefetch\CONHOST.EXE-0C6456FB.pf` | `50E157974BF3D0DA...` | yes |
| `Windows\prefetch\CONSENT.EXE-40419367.pf` | `1A7BFECF5EFDED2F...` | yes |
| `Windows\prefetch\CONTROL.EXE-6EA5489A.pf` | `DFE664A6AC940E8E...` | yes |
| `Windows\prefetch\COREUPDATER.EXE-157C54BB.pf` | `767EE20AB5F9CA96...` | yes |
| `Windows\prefetch\CSRSS.EXE-F3C368CB.pf` | `BC6F7730FF894D6A...` | yes |
| `Windows\prefetch\CTFMON.EXE-795F8130.pf` | `6DDB611E0386EFF7...` | yes |
| `Windows\prefetch\DASHOST.EXE-4B84F273.pf` | `4AE7BBF7AEBAB8CE...` | yes |
| `Windows\prefetch\DEFRAG.EXE-3D9E8D72.pf` | `798E311255BFF590...` | yes |
| `Windows\prefetch\DLLHOST.EXE-15CDDA9C.pf` | `0A5D3E11C506F21F...` | yes |
| `Windows\prefetch\DLLHOST.EXE-4427C062.pf` | `2F22BE4646C5EB77...` | yes |
| `Windows\prefetch\DLLHOST.EXE-4B6CB38A.pf` | `9EE4AF873D803363...` | yes |
| `Windows\prefetch\DLLHOST.EXE-4F1B3E7E.pf` | `FB059C17718353B1...` | yes |
| `Windows\prefetch\DLLHOST.EXE-5DC108BA.pf` | `C7A960819CC3DBC4...` | yes |
| `Windows\prefetch\DLLHOST.EXE-6389524F.pf` | `2E10264BCDDFB8B2...` | yes |
| `Windows\prefetch\DLLHOST.EXE-8A53FEB5.pf` | `6CBCE119C482D9DB...` | yes |
| `Windows\prefetch\DLLHOST.EXE-960426D8.pf` | `C7F483B5BD4DD4B7...` | yes |
| `Windows\prefetch\DLLHOST.EXE-A010D183.pf` | `D8B7C617F6B48AC6...` | yes |
| `Windows\prefetch\DLLHOST.EXE-ACFEFA21.pf` | `ED6808F7BF4724FE...` | yes |
| `Windows\prefetch\DLLHOST.EXE-BF54A4C5.pf` | `E6367C56EC61A720...` | yes |
| `Windows\prefetch\DLLHOST.EXE-C60C3853.pf` | `37838BBCA8474FA3...` | yes |
| `Windows\prefetch\DLLHOST.EXE-E9BDD97B.pf` | `BD364363A6C24519...` | yes |
| `Windows\prefetch\DRVINST.EXE-39D9EAC7.pf` | `90120D433948AF56...` | yes |
| `Windows\prefetch\DWM.EXE-314E93C5.pf` | `E36A6A612B6C18B7...` | yes |
| `Windows\prefetch\EXPLORER.EXE-D5E97654.pf` | `19B55C0673215922...` | yes |
| `Windows\prefetch\FILESYNCCONFIG.EXE-17AB0230.pf` | `D80AECF342378ACE...` | yes |
| `Windows\prefetch\FILESYNCCONFIG.EXE-2A1D7AE2.pf` | `DC7C11571587B358...` | yes |
| `Windows\prefetch\FILESYNCCONFIG.EXE-3C280014.pf` | `69F2973DB6594649...` | yes |
| `Windows\prefetch\FILESYNCCONFIG.EXE-56B37223.pf` | `65BAB14BC449FF84...` | yes |
| `Windows\prefetch\FILESYNCCONFIG.EXE-701A6267.pf` | `1BBAB01423CF51ED...` | yes |
| `Windows\prefetch\FILESYNCCONFIG.EXE-7B307007.pf` | `02045EAE49415845...` | yes |
| `Windows\prefetch\FILESYNCCONFIG.EXE-EB150AEF.pf` | `AD19B4B4735F62C3...` | yes |
| `Windows\prefetch\FIRSTLOGONANIM.EXE-FA0BF656.pf` | `248A994604D8700E...` | yes |
| `Windows\prefetch\FODHELPER.EXE-7F1ED892.pf` | `7BDC935E0E098F1E...` | yes |
| `Windows\prefetch\FONTDRVHOST.EXE-8152304A.pf` | `A2B065F0D1A30431...` | yes |
| `Windows\prefetch\FSQUIRT.EXE-A8FF1DEB.pf` | `51D17E594727F8F0...` | yes |
| `Windows\prefetch\FTK IMAGER.EXE-E67CC266.pf` | `F987689D16C3E44B...` | yes |
| `Windows\prefetch\GENVALOBJ.EXE-12FC6795.pf` | `143CAFB987E9D4AC...` | yes |
| `Windows\prefetch\GPUPDATE.EXE-7EBA4B6F.pf` | `AA02945721574726...` | yes |
| `Windows\prefetch\IPCONFIG.EXE-BFEC2AD0.pf` | `92DC13F24D2AEC46...` | yes |
| `Windows\prefetch\LOCALBRIDGE.EXE-60F55773.pf` | `FAF578F44E749F7B...` | yes |
| `Windows\prefetch\LOGONUI.EXE-F639BD7E.pf` | `689DAB3B6CFB9EF1...` | yes |
| `Windows\prefetch\LPREMOVE.EXE-570BDFF7.pf` | `C36CC2AB08C79DD4...` | yes |
| `Windows\prefetch\MICROSOFTEDGE.EXE-F63C1488.pf` | `2BC0B31455F13F70...` | yes |
| `Windows\prefetch\MICROSOFTEDGECP.EXE-87A5AEE5.pf` | `ABA8FD2EC3DA0847...` | yes |
| `Windows\prefetch\MICROSOFTEDGESH.EXE-441EEE8F.pf` | `1005FFC57F693497...` | yes |
| `Windows\prefetch\MOBSYNC.EXE-B307E1CC.pf` | `E26491A2A590E45B...` | yes |
| `Windows\prefetch\MOUSOCOREWORKER.EXE-4429AC2B.pf` | `F4492C9C0B536ED9...` | yes |
| `Windows\prefetch\MPCMDRUN.EXE-2C9109F9.pf` | `40145A1E85EE4DE0...` | yes |
| `Windows\prefetch\MPCMDRUN.EXE-744C39EC.pf` | `2C6DA228F56B4E75...` | yes |
| `Windows\prefetch\MSCORSVW.EXE-16B291C4.pf` | `1090B4973201AA66...` | yes |
| `Windows\prefetch\MSCORSVW.EXE-8CE1A322.pf` | `B4B4E07C57A4C593...` | yes |
| `Windows\prefetch\MSDTC.EXE-7FFD35C4.pf` | `B04A827B5D521C8A...` | yes |
| `Windows\prefetch\MSIEXEC.EXE-8FFB1633.pf` | `EA4CD425BE00CF0F...` | yes |
| `Windows\prefetch\MSIEXEC.EXE-CDBFC0F7.pf` | `E8E42DC1A6D501F9...` | yes |
| `Windows\prefetch\MSINFO32.EXE-C3C668DA.pf` | `B4E22B7E1AE1A887...` | yes |
| `Windows\prefetch\MSMPENG.EXE-0A0F2761.pf` | `902AB1B403A6169E...` | yes |
| `Windows\prefetch\NGEN.EXE-4A8DA13E.pf` | `67A27DAB270041B9...` | yes |
| `Windows\prefetch\NGEN.EXE-734C6620.pf` | `22FE42552CB0DA08...` | yes |
| `Windows\prefetch\NGENTASK.EXE-0E6CEC17.pf` | `958A136216FCA166...` | yes |
| `Windows\prefetch\NGENTASK.EXE-849BFD75.pf` | `F13099330A4A382F...` | yes |
| `Windows\prefetch\NOTEPAD.EXE-C5670914.pf` | `49F09B1C478082B8...` | yes |
| `Windows\prefetch\ONEDRIVE.EXE-05361D4F.pf` | `88C3E280A57C5435...` | yes |
| `Windows\prefetch\ONEDRIVE.EXE-2DA03F52.pf` | `464516FCB6E5133B...` | yes |
| `Windows\prefetch\ONEDRIVE.EXE-5577B1EF.pf` | `65562A9150EFEF6B...` | yes |
| `Windows\prefetch\ONEDRIVE.EXE-DC5EBEAB.pf` | `6F6BAF03D85C367A...` | yes |
| `Windows\prefetch\ONEDRIVESETUP.EXE-5D730BD3.pf` | `86CE48F714FAC765...` | yes |
| `Windows\prefetch\ONEDRIVESETUP.EXE-630E10DA.pf` | `B8E75190A6489785...` | yes |
| `Windows\prefetch\ONEDRIVESETUP.EXE-808CE70A.pf` | `E32E7B8998DB7C17...` | yes |
| `Windows\prefetch\ONEDRIVESETUP.EXE-86A71997.pf` | `AD74DAD2BF6E8A25...` | yes |
| `Windows\prefetch\ONEDRIVESETUP.EXE-87A620F7.pf` | `DF3A7352267FA2F3...` | yes |
| `Windows\prefetch\OOBENETWORKCONNECTIONFLOW.EXE-B565255B.pf` | `7B12857DA60DEF20...` | yes |
| `Windows\prefetch\Op-SEARCHAPP.EXE-DD93808B-00000001.pf` | `467EAA80502171DC...` | yes |
| `Windows\prefetch\PICKERHOST.EXE-DE4B8E61.pf` | `5DF61FCE9DE2C6B6...` | yes |
| `Windows\prefetch\POWERSHELL.EXE-CA1AE517.pf` | `AB0A761AE2163C35...` | yes |
| `Windows\prefetch\RUNDLL32.EXE-15665F3A.pf` | `2CDA28BC126F7543...` | yes |
| `Windows\prefetch\RUNDLL32.EXE-52A71BD0.pf` | `85FCC8C9BDDBC8B4...` | yes |
| `Windows\prefetch\RUNDLL32.EXE-90265CDD.pf` | `E81B5FD5C2FF5AE8...` | yes |
| `Windows\prefetch\RUNDLL32.EXE-BF72C764.pf` | `8FFE57EDAED2BA6D...` | yes |
| `Windows\prefetch\RUNDLL32.EXE-C0B1E5EB.pf` | `E1628331CBD2C0CA...` | yes |
| `Windows\prefetch\RUNDLL32.EXE-FDCBB5A1.pf` | `340C4F861D1D93B8...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-09C87F04.pf` | `A63B9DE2AFBBA313...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-1163E293.pf` | `51021DD0FB2BCD4D...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-175F5C00.pf` | `33310220BDFEBE89...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-20710195.pf` | `5D4C6A433BE748EE...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-22F13460.pf` | `BECA952D824738CA...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-29D58CE3.pf` | `61DC9141A987F143...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-3DE22D03.pf` | `96C3BC655A69B9BF...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-4551A062.pf` | `F296EEB2EAAB42B7...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-736BE57C.pf` | `B1B9BB0280B6F9EB...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-79DB8DE5.pf` | `295DBC78E9A09E7D...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-7B4A2CEC.pf` | `AB9B7529300EFEF9...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-8439541C.pf` | `8CA9B3F93D439707...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-8EC73A74.pf` | `276B35E7B5E444E9...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-97464BA9.pf` | `02EC1F7065A6C5FC...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-98A50164.pf` | `AE12E332A22F456E...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-ABA14073.pf` | `727C8F346B0DB043...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-B324FAB4.pf` | `9E456C7F216B42F9...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-B8717DC8.pf` | `8044EB083762AFD7...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-BC232995.pf` | `1C0A8224DD1CB4BA...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-C2F50629.pf` | `BB9A7C915DAE2517...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-CB688168.pf` | `D6DCACDAE17C222D...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-D14F4AE9.pf` | `3C4D2AFDEC2712E9...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-D445751A.pf` | `C07F7278EA0353A0...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-D677D422.pf` | `B5BFDC8969F8C378...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-D8B344F8.pf` | `B5AC4691962B605D...` | yes |
| `Windows\prefetch\RUNTIMEBROKER.EXE-FAE12471.pf` | `1FEC4F48AA038765...` | yes |
| `Windows\prefetch\SC.EXE-6C4D4413.pf` | `C6FF8A2EB2A41FC4...` | yes |
| `Windows\prefetch\SEARCHAPP.EXE-416B9235.pf` | `0AAA405E60403707...` | yes |
| `Windows\prefetch\SEARCHFILTERHOST.EXE-44162447.pf` | `4E9A26EF7F106FFB...` | yes |
| `Windows\prefetch\SEARCHPROTOCOLHOST.EXE-69C456C3.pf` | `C8F5D8838ABEC6D4...` | yes |
| `Windows\prefetch\SECHEALTHUI.EXE-290FDD39.pf` | `8741C8CCB13BAE7E...` | yes |
| `Windows\prefetch\SECURITYHEALTHHOST.EXE-06344EE9.pf` | `EE7A5B77525E2CE5...` | yes |
| `Windows\prefetch\SECURITYHEALTHSERVICE.EXE-91B5FB98.pf` | `A9C443A1272502E2...` | yes |
| `Windows\prefetch\SECURITYHEALTHSYSTRAY.EXE-E527A4AE.pf` | `62A7DBEE727C785B...` | yes |
| `Windows\prefetch\SETTINGSYNCHOST.EXE-0130E42A.pf` | `505D3BFA13C43650...` | yes |
| `Windows\prefetch\SETUP64.EXE-6C6157AB.pf` | `5D984AFB6D1B1C39...` | yes |
| `Windows\prefetch\SGRMBROKER.EXE-32481FEB.pf` | `02C96EEBC1599A2F...` | yes |
| `Windows\prefetch\SHELLEXPERIENCEHOST.EXE-742D3712.pf` | `E5F36C2CE1A7002C...` | yes |
| `Windows\prefetch\SIHOST.EXE-115B507F.pf` | `B3931246B8E62AA2...` | yes |
| `Windows\prefetch\SLUI.EXE-3E441AEE.pf` | `C963A1A90BAEAA80...` | yes |
| `Windows\prefetch\SMARTSCREEN.EXE-EACC1250.pf` | `669E0940F2E59F54...` | yes |
| `Windows\prefetch\SMSS.EXE-B5B810DB.pf` | `C17CA6AEABB3A3C4...` | yes |
| `Windows\prefetch\SNIPPINGTOOL.EXE-B23F9DB3.pf` | `8FC390D27E014768...` | yes |
| `Windows\prefetch\SPPEXTCOMOBJ.EXE-7D45A1AB.pf` | `C76853ECE60DD1DC...` | yes |
| `Windows\prefetch\SPPSVC.EXE-96070FE0.pf` | `E744647642B059EF...` | yes |
| `Windows\prefetch\STARTMENUEXPERIENCEHOST.EXE-E7421EF8.pf` | `F65E4063187D63A4...` | yes |
| `Windows\prefetch\SVCHOST.EXE-12871F9D.pf` | `9CFFE55B16B19E59...` | yes |
| `Windows\prefetch\SVCHOST.EXE-15A68A42.pf` | `BF310205C1CB7178...` | yes |
| `Windows\prefetch\SVCHOST.EXE-38C6A0A6.pf` | `1BB686C4ADBA2DC7...` | yes |
| `Windows\prefetch\SVCHOST.EXE-48571A44.pf` | `4E9B20F8F76120B3...` | yes |
| `Windows\prefetch\SVCHOST.EXE-4E8E9E20.pf` | `286676A3EA5C9EA9...` | yes |
| `Windows\prefetch\SVCHOST.EXE-508F55FA.pf` | `AEDA31646A41B42D...` | yes |
| `Windows\prefetch\SVCHOST.EXE-509E2EBB.pf` | `05ADD0F46745CF30...` | yes |
| `Windows\prefetch\SVCHOST.EXE-5D15888E.pf` | `03F2B9AFC3B61DB3...` | yes |
| `Windows\prefetch\SVCHOST.EXE-67EC2DA7.pf` | `074E87648EE9DB3D...` | yes |
| `Windows\prefetch\SVCHOST.EXE-6A249820.pf` | `DA6B323FD58FD0B8...` | yes |
| `Windows\prefetch\SVCHOST.EXE-7C364D53.pf` | `354EDD7ECC0EBD93...` | yes |
| `Windows\prefetch\SVCHOST.EXE-82D6810D.pf` | `59B2AE4AE4AAF6A8...` | yes |
| `Windows\prefetch\SVCHOST.EXE-93307742.pf` | `C09CBC8ADB893191...` | yes |
| `Windows\prefetch\SVCHOST.EXE-B6CF74F4.pf` | `2BD3AEB878E01C95...` | yes |
| `Windows\prefetch\SVCHOST.EXE-BC9FA7C9.pf` | `0B4BC43B0D24AAEC...` | yes |
| `Windows\prefetch\SVCHOST.EXE-BF3D5CA5.pf` | `2E6ED65D0490EFDD...` | yes |
| `Windows\prefetch\SVCHOST.EXE-DAF72364.pf` | `F1B59849E836742B...` | yes |
| `Windows\prefetch\SVCHOST.EXE-DF144105.pf` | `D4F23F60436C51D2...` | yes |
| `Windows\prefetch\SVCHOST.EXE-FDC3FC8E.pf` | `6A6F716EB54ADB43...` | yes |
| `Windows\prefetch\SYSTEMSETTINGS.EXE-BE0858C5.pf` | `0786355AC55FC521...` | yes |
| `Windows\prefetch\SYSTEMSETTINGSADMINFLOWS.EXE-F74198E7.pf` | `1C3857CE5BA24E35...` | yes |
| `Windows\prefetch\TASKHOSTW.EXE-2E5D4B75.pf` | `501B878E082CC9BD...` | yes |
| `Windows\prefetch\TASKKILL.EXE-BE180FC8.pf` | `4CE3ABDA191E7670...` | yes |
| `Windows\prefetch\TEXTINPUTHOST.EXE-00AD3017.pf` | `ECFEA469742F4447...` | yes |
| `Windows\prefetch\TIWORKER.EXE-B4BCBCB8.pf` | `CF785AF552AF979C...` | yes |
| `Windows\prefetch\TRUSTEDINSTALLER.EXE-766EFF52.pf` | `496C12B5396BD01F...` | yes |
| `Windows\prefetch\UPDATEPLATFORM.EXE-C973671D.pf` | `2F9902FE9292260E...` | yes |
| `Windows\prefetch\USERINIT.EXE-5114915C.pf` | `CD41D3D39C24FD97...` | yes |
| `Windows\prefetch\USEROOBEBROKER.EXE-65584ADF.pf` | `1EC24100D7773D40...` | yes |
| `Windows\prefetch\VCREDIST_X64.EXE-0C618270.pf` | `B6FDCEBFB025AA9E...` | yes |
| `Windows\prefetch\VCREDIST_X64.EXE-6C0F7285.pf` | `7E16470E9C57EAF2...` | yes |
| `Windows\prefetch\VCREDIST_X86.EXE-7DFD89B3.pf` | `DF0EC5A79524B514...` | yes |
| `Windows\prefetch\VCREDIST_X86.EXE-FDF1D9F4.pf` | `A633EC9B4092D141...` | yes |
| `Windows\prefetch\VC_REDIST.X64.EXE-3C963723.pf` | `A555C53A9031E338...` | yes |
| `Windows\prefetch\VC_REDIST.X86.EXE-0696732B.pf` | `E0C5A003B5D60CAF...` | yes |
| `Windows\prefetch\VERCLSID.EXE-AB0FD091.pf` | `030A22E97CBC8A5A...` | yes |
| `Windows\prefetch\VGAUTHSERVICE.EXE-779D9D39.pf` | `F12C5156D40E8B66...` | yes |
| `Windows\prefetch\VM3DSERVICE.EXE-F9D7A5D4.pf` | `374951686310D072...` | yes |
| `Windows\prefetch\VMTOOLSD.EXE-90328040.pf` | `EDFF7998E796AD43...` | yes |
| `Windows\prefetch\VMWARERESOLUTIONSET.EXE-38A925F2.pf` | `3235DDCCFF977262...` | yes |
| `Windows\prefetch\VSSVC.EXE-6C8F0C66.pf` | `E0C7E62E2E2DB573...` | yes |
| `Windows\prefetch\WINDOWS.WARP.JITSERVICE.EXE-4173FF0A.pf` | `EEFCD8593A8CB26D...` | yes |
| `Windows\prefetch\WINLOGON.EXE-DEDDC9B6.pf` | `C83E4B3092D56A72...` | yes |
| `Windows\prefetch\WLRMDR.EXE-A7C36FDD.pf` | `A7591837D6B5A2B1...` | yes |
| `Windows\prefetch\WMIADAP.EXE-BB21CD77.pf` | `F314E12B3398CC78...` | yes |
| `Windows\prefetch\WMIAPSRV.EXE-FC8436DD.pf` | `5A23A419EF027C6B...` | yes |
| `Windows\prefetch\WMIPRVSE.EXE-E8B8DD29.pf` | `B41DABF60B1BB627...` | yes |
| `Windows\prefetch\WOWREG32.EXE-CC9C92C1.pf` | `8A9C93BE1EE8FB7A...` | yes |
| `Windows\prefetch\WSCRIPT.EXE-3FF4D889.pf` | `D082F0B2A1C73BAD...` | yes |
| `Windows\prefetch\WUAUCLT.EXE-5D573F0E.pf` | `26A7D58B4AA8A9A1...` | yes |
| `Windows\prefetch\WUDFHOST.EXE-DEBBE5F1.pf` | `88529435D5AD0BC1...` | yes |
| `Windows\prefetch\WWAHOST.EXE-65FEAD56.pf` | `263ACC2431831371...` | yes |
| `Windows\prefetch\WWAHOST.EXE-C833417E.pf` | `B857EB69EE0D5AD1...` | yes |
| `Windows\System32\config\SAM` | `6429738382642740...` | yes |
| `Windows\System32\config\SAM.LOG1` | `566D1F9074DD1904...` | yes |
| `Windows\System32\config\SAM.LOG2` | `6D1325E8F2A30E71...` | yes |
| `Windows\System32\config\SOFTWARE` | `4F61461D38E5F56E...` | yes |
| `Windows\System32\config\SOFTWARE.LOG1` | `4F3CC75F893A2C07...` | yes |
| `Windows\System32\config\SOFTWARE.LOG2` | `EB5FCCB9A821DAA2...` | yes |
| `Windows\System32\config\SYSTEM` | `1D52D3AC890DD7C1...` | yes |
| `Windows\System32\config\SYSTEM.LOG1` | `53928331746E9516...` | yes |
| `Windows\System32\config\SYSTEM.LOG2` | `0006B57153C62DB0...` | yes |

Full hashes: `hashes_before.json` and `hashes_after.json`.

## 3. Tools and commands

Eric Zimmerman tools PECmd (Prefetch), MFTECmd ($MFT) and RECmd (registry, batch file). Each tool ran once; its CSV output is in `out/`.

```
[PECmd] exit=0
  C:\Users\dell\Downloads\Cases\tools\net\PECmd.exe -d C:\Szechuan\case1\evidence_copy\Windows\prefetch --csv C:\Szechuan\case1\out --csvf prefetch.csv -q
[RECmd] exit=0
  C:\Users\dell\Downloads\Cases\tools\net\RECmd\RECmd.exe -d C:\Szechuan\case1\evidence_copy --bn C:\Users\dell\Downloads\Cases\tools\net\RECmd\BatchExamples\Kroll_Batch.reb --csv C:\Szechuan\case1\out --csvf recmd.csv
[MFTECmd] exit=0
  C:\Users\dell\Downloads\Cases\tools\net\MFTECmd.exe -f C:\Szechuan\case1\evidence_copy\$MFT --csv C:\Szechuan\case1\out --csvf mft.csv
```

## 4. Findings summary

| ID | Finding | Time (UTC) | Source (file, row) |
|---|---|---|---|
| F-001 | COREUPDATER.EXE execution | 2020-09-19 03:40:49 | `out/prefetch.csv` row 22 |
| F-002 | coreupdate Run entry | 2020-09-19 03:44:03.5402419 | `out/recmd.csv` row 1317 |
| F-003 | Delete Cached Update Binary RunOnce (benign, OneDrive) (benign, OneDrive) | 2020-09-19 03:37:34.4731170 | `out/recmd.csv` row 389 |
| F-004 | Cruzer Glide 3.0 (Serial 4C530000261130109435) mounted as E: | 2020-09-19 05:08:58.4219485 | `out/recmd.csv` row 3460 |

## 5. Findings in detail

### F-001 - COREUPDATER.EXE execution

**Category:** program-execution  
**Confidence:** medium  
**Source:** PECmd -> `out/prefetch.csv`, row 22

COREUPDATER.EXE executed once on 2020-09-19 03:40:49, uncommon name resembling Windows update, may indicate malicious updater.

Evidence (copied from the source row):

| Column | Value |
|---|---|
| ExecutableName | `COREUPDATER.EXE` |
| RunCount | `1` |
| LastRun | `2020-09-19 03:40:49` |
| SourceFilename | `C:\Szechuan\case1\evidence_copy\Windows\prefetch\COREUPDATER.EXE-157C54BB.pf` |

### F-002 - coreupdate Run entry

**Category:** persistence  
**Confidence:** medium  
**Source:** RECmd -> `out/recmd.csv`, row 1317

Autostart entry "coreupdate" in HKLM\Software\Microsoft\Windows\CurrentVersion\Run launches a PowerShell command that downloads and executes code, indicating malicious persistence.

Evidence (copied from the source row):

| Column | Value |
|---|---|
| HivePath | `C:\Szechuan\case1\evidence_copy\Windows\System32\config\SOFTWARE` |
| Category | `Autoruns` |
| Description | `Run (SYSTEM)` |
| KeyPath | `ROOT\Microsoft\Windows\CurrentVersion\Run` |
| ValueName | `coreupdate` |
| ValueData | `%COMSPEC% /b /c start /b /min powershell -nop -w hidden -c "sleep 0; iex([System.Text.Encoding]::Unicode.GetSt...` |
| LastWriteTimestamp | `2020-09-19 03:44:03.5402419` |

### F-003 - Delete Cached Update Binary RunOnce

**Analyst review:** This RunOnce value only deletes the OneDrive installer's update file (OneDriveSetup.exe). It is a normal OneDrive entry, not part of the attack.

**Category:** persistence  
**Confidence:** medium  
**Source:** RECmd -> `out/recmd.csv`, row 389

RunOnce entry "Delete Cached Update Binary" in HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce deletes a OneDrive update binary, indicating post-execution cleanup of malicious code.

Evidence (copied from the source row):

| Column | Value |
|---|---|
| HivePath | `C:\Szechuan\case1\evidence_copy\Users\Administrator\NTUSER.DAT` |
| Category | `Autoruns` |
| Description | `RunOnce (NTUSER)` |
| KeyPath | `ROOT\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce` |
| ValueName | `Delete Cached Update Binary` |
| ValueData | `C:\Windows\system32\cmd.exe /q /c del /q "C:\Users\Administrator\AppData\Local\Microsoft\OneDrive\Update\OneDr...` |
| LastWriteTimestamp | `2020-09-19 03:37:34.4731170` |

### F-004 - Cruzer Glide 3.0 (Serial 4C530000261130109435) mounted as E:

**Category:** usb  
**Confidence:** medium  
**Source:** RECmd -> `out/recmd.csv`, row 3460

USB mass storage device "Cruzer Glide 3.0" with serial 4C530000261130109435 was mounted as drive E: on 2020-09-19 05:08:58.4219485 UTC, indicating removable media usage.

Evidence (copied from the source row):

| Column | Value |
|---|---|
| HivePath | `C:\Szechuan\case1\evidence_copy\Windows\System32\config\SYSTEM` |
| Category | `Devices` |
| Description | `Mounted Devices` |
| KeyPath | `ROOT\MountedDevices` |
| ValueData | `Name: \DosDevices\E:` |
| LastWriteTimestamp | `2020-09-19 05:08:58.4219485` |

## 6. Limitations

Analysis was limited to Prefetch, MFT, and registry artifacts; event logs, memory dumps, and network traffic were not examined.

## 7. Conclusion

The system was compromised, and the attacker used a disguised updater and autostart entry to maintain persistence.
