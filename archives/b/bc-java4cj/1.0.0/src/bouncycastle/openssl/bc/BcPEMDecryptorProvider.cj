// BcPEMDecryptorProvider.cj — 自动翻译
// 源: org.bouncycastle.openssl.bc.BcPEMDecryptorProvider
// 模块: bouncycastle::openssl::bc

use bouncycastle::openssl::PEMDecryptor
use bouncycastle::openssl::PEMDecryptorProvider
use bouncycastle::openssl::PEMException
use bouncycastle::openssl::PasswordException

class BcPEMDecryptorProvider {

    public func get(dekAlgName: final String): PEMDecryptor {
    return new PEMDecryptor()        {
            public byte[] decrypt(byte[] keyBytes, byte[] iv)
                throws PEMException
            {
                if (password == null)
                {
                    throw new PasswordException("Password is null, but a password is required");
                }

                return PEMUtilities.crypt(false, keyBytes, password, dekAlgName, iv);
            }
        }
    }

    public func decrypt(keyBytes: Array<Int8>, iv: Array<Int8>): Array<Int8> {
    if (password == null)                {
                    throw new PasswordException("Password is null, but a password is required") {
    }
    return PEMUtilities.crypt(false, keyBytes, password, dekAlgName, iv)
    }

}