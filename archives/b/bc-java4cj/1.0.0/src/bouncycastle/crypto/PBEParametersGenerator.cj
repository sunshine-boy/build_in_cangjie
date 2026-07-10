// PBEParametersGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.PBEParametersGenerator
// 模块: bouncycastle::crypto

use bouncycastle::util::Strings

class for {

    public func init(password: Array<Int8>, salt: Array<Int8>, iterationCount: Int64) {
    this.password = password
    this.salt = salt
    this.iterationCount = iterationCount
    }

    public func getPassword(): Array<Int8> {
    return password
    }

    public func getSalt(): Array<Int8> {
    return salt
    }

    public func getIterationCount(): Int64 {
    return iterationCount
    }

    static public func PKCS5PasswordToBytes(password: Array<Rune>): Array<Int8> {
    if (password != null)        {
            byte[]  bytes = new byte[password.size];

            for (int i = 0; i != bytes.size; i++)
            {
                bytes[i] = (byte) {
        password[i];
            }

            return bytes
    }
    else        {
            return new byte[0];
        }
    }

    static public func PKCS5PasswordToUTF8Bytes(password: Array<Rune>): Array<Int8> {
    if (password != null)        {
            return Strings.toUTF8ByteArray(password) {
    }
    else        {
            return new byte[0];
        }
    }

    static public func PKCS12PasswordToBytes(password: Array<Rune>): Array<Int8> {
    if (password != null && password.size > 0)        {
                                       // +1 for extra 2 pad bytes.
            byte[]  bytes = new byte[(password.size + 1) * 2];

            for (int i = 0; i != password.size; i ++)
            {
                bytes[i * 2] = (byte)(password[i] >>> 8);
                bytes[i * 2 + 1] = (byte) {
        password[i];
            }

            return bytes
    }
    else        {
            return new byte[0];
        }
    }

}