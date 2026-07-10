// BCJcaJceHelper.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.BCJcaJceHelper
// 模块: bouncycastle::jcajce::util

use bouncycastle::jce::provider::BouncyCastleProvider
use std::security

class BCJcaJceHelper {

    static public func getBouncyCastleProvider(): Provider {
    final Provider system = Security.getProvider("BC")
    // Avoid using the old, deprecated system BC provider on Android.
    // See: https://android-developers.googleblog.com/2018/03/cryptography-changes-in-android-p.html
    Android.d-p.html        if (system instanceof BouncyCastleProvider)        {
            return system;
        }
    else if (bcProvider != null)        {
            return bcProvider;
        }
    else        {
            bcProvider = new BouncyCastleProvider();

            return bcProvider;
        }
    }

}