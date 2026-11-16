// In-memory stand-in for the part of the Netlify Blobs `Store` interface this
// app uses: get, set (with onlyIfNew), delete and list. Used by unit tests and
// by the local server's "memory" mode. It is not platform code.
//
// One property matters: `set` with `onlyIfNew` checks and writes with no
// `await` in between, so within one Node process it is atomic.

export class MemoryBlobs {
  #entries = new Map();
  #writes = 0;

  async get(key) {
    return this.#entries.has(key) ? this.#entries.get(key).data : null;
  }

  async set(key, data, options = {}) {
    if (options.onlyIfNew && this.#entries.has(key)) {
      return { modified: false };
    }
    this.#writes += 1;
    const etag = `"memory-${this.#writes}"`;
    this.#entries.set(key, { data: String(data), etag });
    return { modified: true, etag };
  }

  async delete(key) {
    this.#entries.delete(key);
  }

  list({ prefix = "", paginate = false } = {}) {
    const blobs = [...this.#entries]
      .filter(([key]) => key.startsWith(prefix))
      .map(([key, entry]) => ({ key, etag: entry.etag }));
    const page = { blobs, directories: [] };
    if (!paginate) {
      return Promise.resolve(page);
    }
    return (async function* pages() {
      yield page;
    })();
  }

  keys() {
    return [...this.#entries.keys()];
  }
}
