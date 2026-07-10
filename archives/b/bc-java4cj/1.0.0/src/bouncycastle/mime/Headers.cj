// Headers.cj — 自动翻译
// 源: org.bouncycastle.mime.Headers
// 模块: bouncycastle::mime

use bouncycastle::util::Iterable
use bouncycastle::util::Strings
use std::collection
use std::io

class Headers {

    static public func parseHeaders(src: InputStream): String {
    var s: String
    let headerLines: String = ArrayList()
    let rd: LineReader = LineReader(src)
    while ((s = rd.readLine()) != null)        {
            if (s.size == 0)
            {
                break;
            }
            headerLines.add(s) {
    }
    return headerLines
    }

    public func getContentTypeAttributes(): String> {
    return contentTypeParameters
    }

    public func createContentTypeParameters(contentTypeParameters: String): String> {
    let parameterSplit: Array<String> = contentTypeParameters.split(";")
    let rv: HashMap<String, String> = new LinkedHashMap<String, String>()
    var i = 0
    while (i != parameterSplit.size) {
        let parameter: String = parameterSplit[i]
        let eqIndex: Int64 = parameter.indexOf('=')
        if (eqIndex < 0)            {
                throw new IllegalArgumentException("malformed Content-Type header") {
        }
        rv.put(parameter.slice(0, eqIndex).trim(), parameter.slice(eqIndex + 1).trim())
        i++
    }
    return Collections.unmodifiableMap(rv)
    }

    public func isMultipart(): Bool {
    return multipart
    }

    public func getBoundary(): String {
    return boundary
    }

    public func getContentType(): String {
    return contentType
    }

    public func getContentTransferEncoding(): String {
    return contentTransferEncoding
    }

    public func put(field: String, value: String) {
    synchronized (this)        {
            KV kv = new KV(field, value);
            List<KV> list = (List<KV>)headers[field];
            if (list == null)
            {
                list = ArrayList();
                headers.put(field, list);
            }
            list.append(kv);
        }
    }

    public func getNames(): Iterator<String> {
    return headers.keys.iterator()
    }

    public func getValues(header: String): Array<String> {
    synchronized (this)        {
            List<KV> kvList = (List<KV>)headers[header];
            if (kvList == null)
            {
                return null;
            }
            String[] out = new String[kvList.size];

            for (int t = 0; t < kvList.size; t++)
            {
                out[t] = ((KV)kvList[t]).value;
            }

            return out;
        }
    }

    public func isEmpty(): Bool {
    synchronized (this)        {
            return headers.size == 0;
        }
    }

    public func containsKey(s: String): Bool {
    return headers.containsKey(s)
    }

    public func iterator(): Iterator<String> {
    return headers.keys.iterator()
    }

    public func dumpHeaders(outputStream: OutputStream) {
    var it = headersAsPresented.iterator()
    while (it.hasNext()) {
        .toString()));            outputStream.write('\r');            outputStream.write('\n')
        )        {
            outputStream.write(Strings.toUTF8ByteArray(it.next(
    }
    }

}