const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder('utf8')

const otsm2Marker = new Uint8Array([0x4f, 0x54, 0x53, 0x4d, 0x32, 0x02]) // "OTSM2\x02"
const codeToFormat = ['text', 'md', 'html', 'json']
const formatToCode = { html: 2, json: 3, md: 1, text: 0 }

function hasMarkerV2(bytes) {
  if (bytes.byteLength < otsm2Marker.byteLength) {
    return false
  }
  for (let i = 0; i < otsm2Marker.byteLength; i++) {
    if (bytes[i] !== otsm2Marker[i]) {
      return false
    }
  }
  return true
}

/**
 * OTSMeta defines the binary OTSM2 serialization container for secrets, sender notes, and files.
 */
class OTSMeta {
  /** @type File[] */
  #files = []

  /** @type String */
  #message = ''

  /** @type String */
  #messageFormat = 'text'

  /** @type String */
  #secret = ''

  /** @type Number */
  #version = 2.0

  /**
   * @param {Uint8Array | ArrayBuffer | String | null} input Raw decrypted OTSM2 bytes or plain text
   */
  constructor(input = null) {
    if (input === null || input === undefined) {
      return
    }

    let bytes
    if (input instanceof Uint8Array) {
      bytes = input
    } else if (input instanceof ArrayBuffer) {
      bytes = new Uint8Array(input)
    } else if (typeof input === 'string') {
      const encoded = textEncoder.encode(input)
      if (!hasMarkerV2(encoded)) {
        this.#secret = input
        return
      }
      bytes = encoded
    } else {
      throw new Error('Unsupported OTSMeta input type')
    }

    if (!hasMarkerV2(bytes)) {
      this.#secret = textDecoder.decode(bytes)
      return
    }

    this.#decodeBinaryV2(bytes)
  }

  /**
   * @param {Uint8Array | ArrayBuffer} bytes Raw decrypted OTSM2 payload
   * @returns {OTSMeta}
   */
  static fromBytes(bytes) {
    return new OTSMeta(bytes)
  }

  #decodeBinaryV2(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    if (bytes.byteLength < otsm2Marker.byteLength + 1 + 2 + 4 + 2) {
      throw new Error('Invalid OTSM2 binary frame: truncated header')
    }

    let pos = otsm2Marker.byteLength
    const fmtCode = bytes[pos]
    pos += 1
    if (fmtCode >= codeToFormat.length) {
      throw new Error(`Invalid OTSM2 format code: ${fmtCode}`)
    }

    const msgLen = view.getUint16(pos, false)
    pos += 2
    if (pos + msgLen > bytes.byteLength) {
      throw new Error('Invalid OTSM2 binary frame: truncated message')
    }
    const msg = textDecoder.decode(bytes.subarray(pos, pos + msgLen))
    pos += msgLen

    if (pos + 4 > bytes.byteLength) {
      throw new Error('Invalid OTSM2 binary frame: missing secret length')
    }
    const secLen = view.getUint32(pos, false)
    pos += 4
    if (pos + secLen > bytes.byteLength) {
      throw new Error('Invalid OTSM2 binary frame: truncated secret body')
    }
    this.#secret = textDecoder.decode(bytes.subarray(pos, pos + secLen))
    pos += secLen

    if (pos + 2 > bytes.byteLength) {
      throw new Error('Invalid OTSM2 binary frame: missing file count')
    }
    const fileCount = view.getUint16(pos, false)
    pos += 2

    for (let i = 0; i < fileCount; i++) {
      if (pos + 2 > bytes.byteLength) {
        throw new Error('Invalid OTSM2 binary frame: truncated filename length')
      }
      const nameLen = view.getUint16(pos, false)
      pos += 2
      if (pos + nameLen > bytes.byteLength) {
        throw new Error('Invalid OTSM2 binary frame: truncated filename')
      }
      const name = textDecoder.decode(bytes.subarray(pos, pos + nameLen))
      pos += nameLen

      if (pos + 2 > bytes.byteLength) {
        throw new Error('Invalid OTSM2 binary frame: truncated filetype length')
      }
      const typeLen = view.getUint16(pos, false)
      pos += 2
      if (pos + typeLen > bytes.byteLength) {
        throw new Error('Invalid OTSM2 binary frame: truncated filetype')
      }
      const type = textDecoder.decode(bytes.subarray(pos, pos + typeLen))
      pos += typeLen

      if (pos + 4 > bytes.byteLength) {
        throw new Error('Invalid OTSM2 binary frame: truncated file length')
      }
      const dataLen = view.getUint32(pos, false)
      pos += 4
      if (pos + dataLen > bytes.byteLength) {
        throw new Error('Invalid OTSM2 binary frame: truncated file data')
      }
      const content = bytes.slice(pos, pos + dataLen)
      pos += dataLen

      this.#files.push(new File([content], name, { type }))
    }

    if (pos !== bytes.byteLength) {
      throw new Error('Invalid OTSM2 binary frame: unexpected trailing bytes')
    }

    this.#message = msg.slice(0, 200)
    this.#messageFormat = this.#message ? codeToFormat[fmtCode] : 'text'
    this.#version = 2.0
  }

  get files() {
    return this.#files
  }

  get message() {
    return this.#message
  }

  set message(msg) {
    this.#message = (msg || '').slice(0, 200)
  }

  get messageFormat() {
    return this.#messageFormat
  }

  set messageFormat(fmt) {
    const valid = ['text', 'md', 'html', 'json']
    this.#messageFormat = valid.includes(fmt) ? fmt : 'text'
  }

  get secret() {
    return this.#secret
  }

  set secret(secret) {
    this.#secret = secret
  }

  get version() {
    return this.#version
  }

  /**
   * Encodes secret, sender note, and raw file attachments into contiguous binary bytes (no Base64).
   * @returns {Promise<Uint8Array>}
   */
  async serializeBytes() {
    const secretBytes = textEncoder.encode(this.#secret || '')
    if (this.#files.length === 0 && !this.#message && !hasMarkerV2(secretBytes)) {
      return secretBytes
    }

    const msgBytes = textEncoder.encode((this.#message || '').slice(0, 200))
    const fmtCode = msgBytes.byteLength > 0 ? formatToCode[this.#messageFormat] ?? 0 : 0

    const encodedFiles = await Promise.all(this.#files.map(async f => ({
      data: new Uint8Array(await f.arrayBuffer()),
      name: textEncoder.encode(f.name || ''),
      type: textEncoder.encode(f.type || ''),
    })))

    let totalLen = otsm2Marker.byteLength + 1 + 2 + msgBytes.byteLength + 4 + secretBytes.byteLength + 2
    for (const ef of encodedFiles) {
      totalLen += 2 + ef.name.byteLength + 2 + ef.type.byteLength + 4 + ef.data.byteLength
    }

    const buf = new Uint8Array(totalLen)
    const view = new DataView(buf.buffer)
    let pos = 0

    buf.set(otsm2Marker, pos)
    pos += otsm2Marker.byteLength
    buf[pos] = fmtCode
    pos += 1

    view.setUint16(pos, msgBytes.byteLength, false)
    pos += 2
    buf.set(msgBytes, pos)
    pos += msgBytes.byteLength

    view.setUint32(pos, secretBytes.byteLength, false)
    pos += 4
    buf.set(secretBytes, pos)
    pos += secretBytes.byteLength

    view.setUint16(pos, encodedFiles.length, false)
    pos += 2

    for (const ef of encodedFiles) {
      view.setUint16(pos, ef.name.byteLength, false)
      pos += 2
      buf.set(ef.name, pos)
      pos += ef.name.byteLength

      view.setUint16(pos, ef.type.byteLength, false)
      pos += 2
      buf.set(ef.type, pos)
      pos += ef.type.byteLength

      view.setUint32(pos, ef.data.byteLength, false)
      pos += 4
      buf.set(ef.data, pos)
      pos += ef.data.byteLength
    }

    return buf
  }
}

export default OTSMeta
