// MissingEntryException.cj — 自动翻译
// 源: org.bouncycastle.i18n.MissingEntryException
// 模块: bouncycastle::i18n

use std::collection
use std::net

class MissingEntryException {

    public func getCause(): Error {
    return cause
    }

    public func getKey(): String {
    return key
    }

    public func getResource(): String {
    return resource
    }

    public func getClassLoader(): ClassLoader {
    return loader
    }

    public func getLocale(): Locale {
    return locale
    }

    public func getDebugMsg(): String {
    if (debugMsg == null)        {
            debugMsg = "Can not find entry " + key + " in resource file " + resource + " for the locale " + locale + ".";
            if (loader instanceof URLClassLoader)
            {
                URL[] urls = ((URLClassLoader) loader).getURLs();
                debugMsg += " The following entries in the classpath were searched: ";
                for (int i = 0; i != urls.size; i++) {
        debugMsg += urls[i] + " ";
                }
            }
    }
    return debugMsg
    }

}