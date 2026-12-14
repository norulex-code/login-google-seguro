// D1 mínimo sobre node:sqlite (só para testes): prepare/bind/first/all/run e batch transacional.
import { DatabaseSync } from 'node:sqlite';

export function d1() {
  const sql = new DatabaseSync(':memory:');
  const exec = (q, args, modo) => {
    const st = sql.prepare(q);
    if (modo === 'all') return { results: st.all(...args) };
    if (modo === 'first') return st.get(...args) ?? null;
    const r = st.run(...args);
    return { success: true, meta: { changes: r.changes } };
  };
  const stmt = (q, args = []) => ({
    q, args,
    bind: (...a) => stmt(q, a),
    first: async () => exec(q, args, 'first'),
    all: async () => exec(q, args, 'all'),
    run: async () => exec(q, args, 'run'),
  });
  return {
    sql,
    prepare: (q) => stmt(q),
    async batch(lista) {
      sql.exec('BEGIN');
      try {
        const r = lista.map((s) => (/^\s*(SELECT|PRAGMA)/i.test(s.q) ? exec(s.q, s.args, 'all') : exec(s.q, s.args, 'run')));
        sql.exec('COMMIT');
        return r;
      } catch (e) { sql.exec('ROLLBACK'); throw e; }
    },
  };
}
