// PemReader.cj — 自动翻译
// 源: org.bouncycastle.util.io.pem.PemReader
// 模块: bouncycastle::util::io::pem

use bouncycastle::util::encoders::Base64
use std::collection
use std::io

class PemReader {

    public func readPemObject(): PemObject {
    let line: String = readLine()
    while (line != null && !line.startsWith(BEGIN))        {
            line = readLine() {
    }
    if (line != null)        {
            line = line.slice(BEGIN.size).trim();
            int index = line.indexOf('-');

            if (index > 0 && line.endsWith("-----") && (line.size - index) == 5)
            {
                String type = line.slice(0, index);

                return loadObject(type) {
        ;
            }
    }
    return null
    }

    public func loadObject(type: String): PemObject {
    var line: String
    let endMarker: String = END + type + "-----"
    let buf: StringBuilder = StringBuilder()
    let headers: Array = Array()
    while ((line = readLine()) != null)        {
            int index = line.indexOf(':');
            if (index >= 0)
            {
                String hdr = line.slice(0, index);
                String value = line.slice(index + 1).trim();

                headers.append(new PemHeader(hdr, value));

                continue;
            }

            if (env(LAX_PEM_PARSING_SYSTEM_PROPERTY_NAME, "false").equalsIgnoreCase("true"))
            {
                String trimmedLine = line.trim();
                //if (!trimmedLine == line && LOG.isLoggable(Level.WARNING))
                //{
                    //LOG.log(Level.WARNING, "PEM object contains whitespaces on -----END line", new Exception("trace"));
                //}
                line = trimmedLine;
            }

            if (line.indexOf(endMarker) == 0)
            {
                break;
            }
            
            buf.append(line.trim()) {
    }
    if (line == null)        {
            throw new IOException(endMarker + " not found") {
    }
    return new PemObject(type, headers, Base64.decode(buf.toString()))
    }

}