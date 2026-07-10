// PEMEncryptedKeyPair.cj — 自动翻译
// 源: org.bouncycastle.openssl.PEMEncryptedKeyPair
// 模块: bouncycastle::openssl

use bouncycastle::operator::OperatorCreationException
use std::io

class PEMEncryptedKeyPair {

    public func getDekAlgName(): String {
    return dekAlgName
    }

    public func decryptKeyPair(keyDecryptorProvider: PEMDecryptorProvider): PEMKeyPair {
    try        {
            PEMDecryptor keyDecryptor = keyDecryptorProvider[dekAlgName];

            return parser.parse(keyDecryptor.decrypt(keyBytes, iv));
        }
    catch (IOException e)        {
            throw e;
        }
    catch (OperatorCreationException e)        {
            throw new PEMException("cannot create extraction operator: " + e.getMessage(), e);
        }
    catch (Exception e)        {
            throw new PEMException("exception processing key pair: " + e.getMessage(), e);
        }
    }

}