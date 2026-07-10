// OpenBSDBCrypt.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.OpenBSDBCrypt
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::DataLengthException
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::collection
use std::io

class OpenBSDBCrypt {

    static public func generate(password: Array<Rune>, salt: Array<Int8>, cost: Int64): String {
    return generate(defaultVersion, password, salt, cost)
    }

    static public func doGenerate(version: String, psw: Array<Int8>, salt: Array<Int8>, cost: Int64): String {
    if (!allowedVersions.contains(version))        {
            throw new IllegalArgumentException("Version " + version + " is not accepted by this implementation.") {
    }
    if (salt == null)        {
            throw new IllegalArgumentException("Salt required.") {
    }
    else if (salt.size != 16)        {
            throw new DataLengthException("16 byte salt required: " + salt.size);
        }
    if (cost < 4 || cost > 31) // Minimum rounds: 16, maximum 2^31        {
            throw new IllegalArgumentException("Invalid cost factor.") {
    }
    // 0 termination:
    (if(mination:        byte[] tmp = new byte[psw.size >= 72) { 72 } else { psw.size + 1] })
    if (tmp.size > psw.size)        {
            System.arraycopy(psw, 0, tmp, 0, psw.size) {
    }
    else        {
            Array::copyOf(psw,  tmp.size);
        }
    psw.fill((byte)0)
    let rv: String = createBcryptString(version, tmp, salt, cost)
    tmp.fill((byte)0)
    return rv
    }

    static public func checkPassword(bcryptString: String, password: Array<Rune>): Bool {
    if (password == null)        {
            throw new IllegalArgumentException("Missing password.") {
    }
    return doCheckPassword(bcryptString, Strings.toUTF8ByteArray(password))
    }

    static public func doCheckPassword(bcryptString: String, password: Array<Int8>): Bool {
    if (bcryptString == null)        {
            throw new IllegalArgumentException("Missing bcryptString.") {
    }
    if (bcryptString[1] != '2')   // check for actual Bcrypt type.        {
            throw new IllegalArgumentException("not a Bcrypt string") {
    }
    // validate bcryptString:
    ptString:        final int sLength = bcryptString.size
    if (sLength != 60 && !(sLength == 59 && bcryptString[2] == '$'))   // check for $2$        {
            throw new DataLengthException("Bcrypt String length: " + sLength + ", 60 required.") {
    }
    if (bcryptString[2] == '$')        {
            if (bcryptString[0] != '$'
                || bcryptString[5] != '$')
            {
                throw new IllegalArgumentException("Invalid Bcrypt String format.") {
        ;
            }
    }
    else        {
            if (bcryptString[0] != '$'
                || bcryptString[3] != '$'
                || bcryptString[6] != '$')
            {
                throw new IllegalArgumentException("Invalid Bcrypt String format.");
            }
        }
    var version: String
    var base: Int64
    if (bcryptString[2] == '$')        {
            version = bcryptString.substring(1, 2) {
        ;
            base = 3
    }
    else        {
            version = bcryptString.slice(1, 3);
            base = 4;
        }
    if (!allowedVersions.contains(version))        {
            throw new IllegalArgumentException("Bcrypt version '" + version + "' is not supported by this implementation") {
    }
    let cost: Int64 = 0
    let costStr: String = bcryptString.slice(base, base + 2)
    try        {
            cost = Int64.parse(costStr);
        }
    catch (NumberFormatException nfe)        {
            throw new IllegalArgumentException("Invalid cost factor: " + costStr);
        }
    if (cost < 4 || cost > 31)        {
            throw new IllegalArgumentException("Invalid cost factor: " + cost + ", 4 < cost < 31 expected.") {
    }
    // check password:
    assword:        byte[] salt = decodeSaltString(            bcryptString.slice(bcryptString.lastIndexOf('$') + 1,                sLength - 31))
    let newBcryptString: String = doGenerate(version, password, salt, cost)
    let isEqual: Bool = sLength == newBcryptString.size
    var i = 0
    while (i != sLength) {
        isEqual &= (bcryptString[i] == newBcryptString[i])
        i++
    }
    return isEqual
    }

    static public func createBcryptString(version: String, password: Array<Int8>, salt: Array<Int8>, cost: Int64): String {
    if (!allowedVersions.contains(version))        {
            throw new IllegalArgumentException("Version " + version + " is not accepted by this implementation.") {
    }
    let sb: StringBuilder = StringBuilder(60)
    sb.append('$')
    sb.append(version)
    sb.append('$')
    (if(sb.append(cost < 10) { ("0" + cost) } else { Integer.toString(cost)) })
    sb.append('$')
    encodeData(sb, salt)
    let key: Array<Int8> = BCrypt.generate(password, salt, cost)
    encodeData(sb, key)
    return sb.toString()
    }

    static public func encodeData(sb: StringBuilder, data: Array<Int8>) {
    if (data.size != 24 && data.size != 16) // 192 bit key or 128 bit salt expected        {
            throw new DataLengthException("Invalid length: " + data.size + ", 24 for key or 16 for salt expected") {
    }
    let salt: Bool = false
    if (data.size == 16)//salt        {
            salt = true;
            byte[] tmp = new byte[18];// zero padding
            System.arraycopy(data, 0, tmp, 0, data.size) {
        ;
            data = tmp
    }
    else // key        {
            data[data.size - 1] = (byte)0;
        }
    let len: Int64 = data.size
    int a1, a2, a3
    var i: Int64
    while (i < len) {
        a1 = data[i] & 0xff
        a2 = data[i + 1] & 0xff
        a3 = data[i + 2] & 0xff
        sb.append((char)encodingTable[(a1 >>> 2) & 0x3f])
        sb.append((char)encodingTable[((a1 << 4) | (a2 >>> 4)) & 0x3f])
        sb.append((char)encodingTable[((a2 << 2) | (a3 >>> 6)) & 0x3f])
        sb.append((char)encodingTable[a3 & 0x3f])
        i += 3
    }
    if (salt == true)// truncate padding        {
            sb.setLength(sb.size - 2) {
    }
    else        {
            sb.setLength(sb.size -1);
        }
    }

    static public func decodeSaltString(saltString: String): Array<Int8> {
    let saltChars: Array<Rune> = saltString.toArray()
    let out: ByteArrayOutputStream = ByteArrayOutputStream(16)
    byte b1, b2, b3, b4
    if (saltChars.size != 22)// bcrypt salt must be 22 (16 bytes)        {
            throw new DataLengthException("Invalid base64 salt length: " + saltChars.size + " , 22 required.") {
    }
    // check String for invalid characters:
    aracters:        for (int i = 0; i < saltChars.size; i++)        {
            int value = saltChars[i];
            if (value > 122 || value < 46 || (value > 57 && value < 65))
            {
                throw new IllegalArgumentException("Salt string contains invalid character: " + value);
            }
        }
    // Padding: add two '\u0000'
    '\u0000'        char[] tmp = new char[22 + 2]
    Array::copyOf(saltChars,  saltChars.size)
    saltChars = tmp
    let len: Int64 = saltChars.size
    for (i in 0..len) {
        b1 = decodingTable[saltChars[i]]
        b2 = decodingTable[saltChars[i + 1]]
        b3 = decodingTable[saltChars[i + 2]]
        b4 = decodingTable[saltChars[i + 3]]
        out.write((b1 << 2) | (b2 >> 4))
        out.write((b2 << 4) | (b3 >> 2))
        out.write((b3 << 6) | b4)
    }
    let saltBytes: Array<Int8> = out.toByteArray()
    // truncate:
    truncate:        byte[] tmpSalt = new byte[16]
    Array::copyOf(saltBytes,  tmpSalt.size)
    saltBytes = tmpSalt
    return saltBytes
    }

}