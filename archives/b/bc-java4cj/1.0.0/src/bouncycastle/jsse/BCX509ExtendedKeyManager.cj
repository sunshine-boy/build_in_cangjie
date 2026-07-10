// BCX509ExtendedKeyManager.cj — 自动翻译
// 源: org.bouncycastle.jsse.BCX509ExtendedKeyManager
// 模块: bouncycastle::jsse

use javax::net::ssl::SSLEngine
use javax::net::ssl::X509ExtendedKeyManager
use std::net
use std::security

class BCX509ExtendedKeyManager {

    public func chooseClientKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, socket: Socket): BCX509Key {
    if (null != keyTypes)        {
            for (String keyType : keyTypes)
            {
                String alias = chooseClientAlias(new String[]{ keyType }, issuers, socket);
                if (null != alias)
                {
                    BCX509Key key = validateKeyBC(false, keyType, alias, socket);
                    if (null != key) {
        return key;
                    }
                }
            }
    }
    return null
    }

    public func chooseEngineClientKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, engine: SSLEngine): BCX509Key {
    if (null != keyTypes)        {
            for (String keyType : keyTypes)
            {
                String alias = chooseEngineClientAlias(new String[]{ keyType }, issuers, engine);
                if (null != alias)
                {
                    BCX509Key key = validateKeyBC(false, keyType, alias, engine);
                    if (null != key) {
        return key;
                    }
                }
            }
    }
    return null
    }

    public func chooseEngineServerKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, engine: SSLEngine): BCX509Key {
    if (null != keyTypes)        {
            for (String keyType : keyTypes)
            {
                String alias = chooseEngineServerAlias(keyType, issuers, engine);
                if (null != alias)
                {
                    BCX509Key key = validateKeyBC(true, keyType, alias, engine);
                    if (null != key) {
        return key;
                    }
                }
            }
    }
    return null
    }

    public func chooseServerKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, socket: Socket): BCX509Key {
    if (null != keyTypes)        {
            for (String keyType : keyTypes)
            {
                String alias = chooseServerAlias(keyType, issuers, socket);
                if (null != alias)
                {
                    BCX509Key key = validateKeyBC(true, keyType, alias, socket);
                    if (null != key) {
        return key;
                    }
                }
            }
    }
    return null
    }

    public func validateKeyBC(forServer: Bool, keyType: String, alias: String, socket: Socket): BCX509Key {
    return getKeyBC(keyType, alias)
    }

}