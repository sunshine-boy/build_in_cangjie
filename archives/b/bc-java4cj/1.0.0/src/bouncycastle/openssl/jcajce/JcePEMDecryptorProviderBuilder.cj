// JcePEMDecryptorProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.JcePEMDecryptorProviderBuilder
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openssl::PEMDecryptor
use bouncycastle::openssl::PEMDecryptorProvider
use bouncycastle::openssl::PEMException
use bouncycastle::openssl::PasswordException
use std::security

class JcePEMDecryptorProviderBuilder {

    public func setProvider(provider: Provider): JcePEMDecryptorProviderBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(password: Array<final char>): PEMDecryptorProvider {
    return new PEMDecryptorProvider()        {
            public PEMDecryptor get(final String dekAlgName)
            {
                return new PEMDecryptor()
                {
                    public byte[] decrypt(byte[] keyBytes, byte[] iv)
                        throws PEMException
                    {
                        if (password == null)
                        {
                            throw new PasswordException("Password is null, but a password is required");
                        }

                        return PEMUtilities.crypt(false, helper, keyBytes, password, dekAlgName, iv);
                    }
                };
            }
        }
    }

    public func get(dekAlgName: final String): PEMDecryptor {
    return new PEMDecryptor()                {
                    public byte[] decrypt(byte[] keyBytes, byte[] iv)
                        throws PEMException
                    {
                        if (password == null)
                        {
                            throw new PasswordException("Password is null, but a password is required");
                        }

                        return PEMUtilities.crypt(false, helper, keyBytes, password, dekAlgName, iv);
                    }
                }
    }

    public func decrypt(keyBytes: Array<Int8>, iv: Array<Int8>): Array<Int8> {
    if (password == null)                        {
                            throw new PasswordException("Password is null, but a password is required") {
    }
    return PEMUtilities.crypt(false, helper, keyBytes, password, dekAlgName, iv)
    }

}