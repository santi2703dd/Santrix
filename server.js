
const express = require('express');
const crypto = require('crypto');
const pg = require('pg');

pg.types.setTypeParser(1700, parseFloat);
pg.types.setTypeParser(20, parseInt);

const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

const app = express();
app.use(express.json());

const SECRET = process.env.SESSION_SECRET || 'cambiar-por-una-clave-segura';

const sign = value =>
  crypto.createHmac('sha256', SECRET).update(value).digest('hex');

const q = (sql, params) =>
  pool.query(sql, params).then(result => result.rows);

const tx = async fn => {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
};

const h = fn => (req, res) =>
  fn(req, res).catch(error =>
    res.status(400).json({ error: error.message })
  );

// =========================================
// AUTENTICACIÓN: ADMINISTRADOR ÚNICO
// =========================================

const esMaestra = async clave => {
  const master = (await q(
    "SELECT v FROM config WHERE k='master'"
  ))[0];

  if (master) {
    return master.v === sign(clave);
  }

  return clave === process.env.APP_PASS;
};

const claveValida = async clave => {
  clave = String(clave || '');

  if (clave.length < 4) {
    throw new Error('La clave debe tener mínimo 4 caracteres');
  }

  if (await esMaestra(clave)) {
    throw new Error('La nueva clave debe ser diferente');
  }

  return sign(clave);
};

// LOGIN
app.post('/api/login', h(async (req, res) => {
  const usuario = String(req.body.usuario || '').toUpperCase();
  const clave = String(req.body.clave || '');

  const adminUser = String(
    process.env.APP_USER || 'ADMIN'
  ).toUpperCase();

  if (usuario !== adminUser || !clave) {
    return res.status(403).json({
      error: 'Usuario o clave incorrectos'
    });
  }

  if (!(await esMaestra(clave))) {
    return res.status(403).json({
      error: 'Usuario o clave incorrectos'
    });
  }

  const timestamp = Date.now().toString();
  const nombre = Buffer.from('Administrador').toString('base64url');

  const signature = sign(timestamp + '.' + nombre);

  res.setHeader(
    'Set-Cookie',
    `s=${timestamp}.${nombre}.${signature}; HttpOnly; Path=/; Max-Age=43200; SameSite=Lax`
  );

  res.json({ cajero: 'Administrador' });
}));

// LOGOUT
app.post('/api/logout', (req, res) => {
  res.setHeader(
    'Set-Cookie',
    's=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax'
  );

  res.json({ ok: 1 });
});

// PROTECCIÓN DE RUTAS
app.use('/api', (req, res, next) => {
  const cookie = (req.headers.cookie || '')
    .match(/s=(\d+)\.([\w-]+)\.([a-f0-9]+)/);

  if (cookie) {
    const timestamp = Number(cookie[1]);
    const payload = cookie[2];
    const signature = cookie[3];

    const expected = sign(timestamp + '.' + payload);

    const valid =
      timestamp <= Date.now() &&
      Date.now() - timestamp < 43200000 &&
      signature.length === expected.length &&
      crypto.timingSafeEqual(
        Buffer.from(signature),
        Buffer.from(expected)
      );

    if (valid) {
      try {
        const nombre = Buffer.from(
          payload,
          'base64url'
        ).toString();

        if (nombre === 'Administrador') {
          req.cajero = 'Administrador';
          return next();
        }
      } catch (error) {
        // Cookie inválida
      }
    }
  }

  res.status(401).json({ error: 'No autorizado' });
});

// IDENTIDAD
app.get('/api/yo', (req, res) => {
  res.json({ cajero: 'Administrador' });
});

// =========================================
// PRODUCTOS
// =========================================

app.get('/api/productos', h(async (req, res) => {
  res.json(await q(`
    SELECT *
    FROM productos
    WHERE activo = TRUE
    ORDER BY nombre
  `));
}));

app.post('/api/productos', h(async (req, res) => {
  const b = req.body;

  const nombre = String(b.nombre || '').trim();

  if (!nombre) {
    throw new Error('El nombre del producto es obligatorio');
  }

  const values = [
    nombre,
    b.codigo_barras || null,
    b.atajo || null,
    b.precio ?? 0,
    b.costo ?? 0,
    b.stock ?? 0,
    b.stock_minimo ?? 0
  ];

  try {
    if (b.id) {
      await q(`
        UPDATE productos
        SET nombre=$1,
            codigo_barras=$2,
            atajo=$3,
            precio=$4,
            costo=$5,
            stock=$6,
            stock_minimo=$7
        WHERE id=$8
      `, [...values, b.id]);
    } else {
      await q(`
        INSERT INTO productos(
          nombre,
          codigo_barras,
          atajo,
          precio,
          costo,
          stock,
          stock_minimo
        )
        VALUES($1,$2,$3,$4,$5,$6,$7)
      `, values);
    }
  } catch (error) {
    if (error.code === '23505') {
      throw new Error(
        'Ese código de barras o atajo ya lo usa otro producto'
      );
    }

    throw error;
  }

  res.json({ ok: 1 });
}));

app.delete('/api/productos/:id', h(async (req, res) => {
  await q(`
    UPDATE productos
    SET activo=FALSE,
        codigo_barras=NULL,
        atajo=NULL
    WHERE id=$1
  `, [req.params.id]);

  res.json({ ok: 1 });
}));

// =========================================
// CUENTAS
// =========================================

app.get('/api/cuentas', h(async (req, res) => {
  res.json(await q(`
    SELECT
      c.id,
      c.nombre,
      COALESCE(
        json_agg(
          json_build_object(
            'id',i.id,
            'nombre',p.nombre,
            'cantidad',i.cantidad,
            'precio',i.precio_unitario
          )
          ORDER BY i.id
        ) FILTER (WHERE i.id IS NOT NULL),
        '[]'
      ) AS items
    FROM cuentas c
    LEFT JOIN cuenta_items i ON i.cuenta_id=c.id
    LEFT JOIN productos p ON p.id=i.producto_id
    WHERE c.estado='abierta'
    GROUP BY c.id
    ORDER BY c.id
  `));
}));

app.post('/api/cuentas', h(async (req, res) => {
  const cuenta = (await q(`
    INSERT INTO cuentas(nombre)
    VALUES(
      'Cuenta ' || (
        COALESCE((SELECT MAX(id) FROM cuentas), 0) + 1
      )
    )
    RETURNING id
  `))[0];

  res.json(cuenta);
}));

// =========================================
// AGREGAR PRODUCTOS A CUENTAS
// =========================================

app.post('/api/cuentas/:id/agregar', h(async (req, res) => {
  await tx(async client => {
    const cuenta = await client.query(`
      SELECT id
      FROM cuentas
      WHERE id=$1 AND estado='abierta'
      FOR UPDATE
    `, [req.params.id]);

    if (!cuenta.rowCount) {
      throw new Error('La cuenta ya no está abierta.');
    }

    const producto = await client.query(`
      SELECT id,nombre,stock,precio
      FROM productos
      WHERE id=$1 AND activo=TRUE
      FOR UPDATE
    `, [req.body.producto_id]);

    if (!producto.rowCount) {
      throw new Error('El producto no existe o está inactivo.');
    }

    const p = producto.rows[0];

    const item = await client.query(`
      SELECT id,cantidad
      FROM cuenta_items
      WHERE cuenta_id=$1 AND producto_id=$2
      FOR UPDATE
    `, [req.params.id, req.body.producto_id]);

    const actual = item.rowCount
      ? Number(item.rows[0].cantidad)
      : 0;

    if (actual + 1 > Number(p.stock)) {
      throw new Error(
        `Stock insuficiente de "${p.nombre}". Disponible: ${p.stock}.`
      );
    }

    if (item.rowCount) {
      await client.query(`
        UPDATE cuenta_items
        SET cantidad=cantidad+1
        WHERE id=$1
      `, [item.rows[0].id]);
    } else {
      await client.query(`
        INSERT INTO cuenta_items(
          cuenta_id,
          producto_id,
          cantidad,
          precio_unitario
        )
        VALUES($1,$2,1,$3)
      `, [
        req.params.id,
        req.body.producto_id,
        p.precio
      ]);
    }
  });

  res.json({ ok: 1 });
}));

// =========================================
// MODIFICAR CANTIDADES
// =========================================

app.post('/api/items/:id', h(async (req, res) => {
  const delta = Number(req.body.delta);

  if (!Number.isInteger(delta) || delta === 0) {
    throw new Error('Cantidad inválida.');
  }

  await tx(async client => {
    const result = await client.query(`
      SELECT
        i.id,
        i.cuenta_id,
        i.cantidad,
        i.producto_id,
        p.nombre,
        p.stock
      FROM cuenta_items i
      JOIN productos p ON p.id=i.producto_id
      WHERE i.id=$1
      FOR UPDATE OF i,p
    `, [req.params.id]);

    if (!result.rowCount) {
      throw new Error('El producto ya no está en la cuenta.');
    }

    const item = result.rows[0];
    const nueva = Number(item.cantidad) + delta;

    if (nueva > Number(item.stock)) {
      throw new Error(
        `Stock insuficiente de "${item.nombre}". Disponible: ${item.stock}.`
      );
    }

    if (nueva <= 0) {
      await client.query(
        'DELETE FROM cuenta_items WHERE id=$1',
        [item.id]
      );
    } else {
      await client.query(`
        UPDATE cuenta_items
        SET cantidad=$2
        WHERE id=$1
      `, [item.id, nueva]);
    }
  });

  res.json({ ok: 1 });
}));

// =========================================
// FACTURAR Y DESCONTAR INVENTARIO
// =========================================

app.post('/api/cuentas/:id/cobrar', h(async (req, res) => {
  const metodo = req.body.metodo;

  if (!['efectivo', 'nequi'].includes(metodo)) {
    throw new Error('Método de pago inválido.');
  }

  const pagado = metodo === 'efectivo'
    ? Number(req.body.pagado)
    : null;

  if (metodo === 'efectivo' &&
      (!Number.isFinite(pagado) || pagado < 0)) {
    throw new Error('El dinero recibido no es válido.');
  }

  const ventaId = await tx(async client => {
    const cuenta = await client.query(`
      SELECT id
      FROM cuentas
      WHERE id=$1 AND estado='abierta'
      FOR UPDATE
    `, [req.params.id]);

    if (!cuenta.rowCount) {
      throw new Error('La cuenta ya no está abierta.');
    }

    const items = await client.query(`
      SELECT
        i.producto_id,
        i.cantidad,
        p.nombre,
        p.stock
      FROM cuenta_items i
      JOIN productos p ON p.id=i.producto_id
      WHERE i.cuenta_id=$1
      FOR UPDATE OF i,p
    `, [req.params.id]);

    if (!items.rowCount) {
      throw new Error('La cuenta no tiene productos.');
    }

    for (const item of items.rows) {
      if (Number(item.cantidad) > Number(item.stock)) {
        throw new Error(
          `Stock insuficiente de "${item.nombre}".`
        );
      }
    }

    const total = items.rows.reduce(
      (sum, item) => sum + (
        Number(item.cantidad) *
        Number(item.precio_unitario || 0)
      ),
      0
    );

    // Verificar pago en efectivo
    if (metodo === 'efectivo' && pagado < total) {
      throw new Error('El dinero recibido es insuficiente.');
    }

    // Descontar inventario
    for (const item of items.rows) {
      const update = await client.query(`
        UPDATE productos
        SET stock=stock-$1
        WHERE id=$2 AND stock >= $1
        RETURNING id
      `, [item.cantidad, item.producto_id]);

      if (!update.rowCount) {
        throw new Error(
          `No hay stock suficiente de "${item.nombre}".`
        );
      }
    }

    // Registrar venta mediante función SQL
    const cobro = await client.query(
      'SELECT cobrar_cuenta($1,$2,$3) AS id',
      [req.params.id, metodo, pagado]
    );

    const id = cobro.rows[0]?.id;

    if (!id) {
      throw new Error('No se pudo registrar la venta.');
    }

    return id;
  });

  res.json({
    ok: 1,
    venta_id: ventaId
  });
}));

app.delete('/api/cuentas/:id', h(async (req, res) => {
  await q(`
    UPDATE cuentas
    SET estado='anulada'
    WHERE id=$1 AND estado='abierta'
  `, [req.params.id]);

  res.json({ ok: 1 });
}));

// =========================================
// CAMBIAR CLAVE DEL ADMINISTRADOR
// =========================================

app.post('/api/clave-maestra', h(async (req, res) => {
  const hash = await claveValida(req.body.clave);

  await q(`
    INSERT INTO config(k,v)
    VALUES('master',$1)
    ON CONFLICT(k)
    DO UPDATE SET v=EXCLUDED.v
  `, [hash]);

  res.json({ ok: 1 });
}));

// =========================================
// CAJA
// =========================================

app.get('/api/caja', h(async (req, res) => {
  const caja = (await q(`
    SELECT
      c.*,
      COALESCE((
        SELECT SUM(total)
        FROM ventas
        WHERE caja_id=c.id
        AND metodo_pago='efectivo'
      ),0) AS ventas,
      COALESCE((
        SELECT SUM(total)
        FROM ventas
        WHERE caja_id=c.id
        AND metodo_pago='nequi'
      ),0) AS nequi
    FROM cajas c
    WHERE estado='abierta'
    ORDER BY id DESC
    LIMIT 1
  `))[0] || null;

  res.json(caja);
}));

app.post('/api/caja/abrir', h(async (req, res) => {
  const monto = Number(req.body.monto ?? 0);

  if (!Number.isFinite(monto) || monto < 0) {
    throw new Error('Monto inicial inválido.');
  }

  const result = await q(`
    INSERT INTO cajas(monto_inicial)
    SELECT $1
    WHERE NOT EXISTS(
      SELECT 1 FROM cajas WHERE estado='abierta'
    )
    RETURNING id
  `, [monto]);

  if (!result.length) {
    throw new Error('Ya existe una caja abierta.');
  }

  res.json({ ok: 1, id: result[0].id });
}));

app.post('/api/caja/cerrar', h(async (req, res) => {
  const contado = Number(req.body.contado);

  if (!Number.isFinite(contado) || contado < 0) {
    throw new Error('El dinero contado no es válido.');
  }

  const caja = (await q(`
    SELECT id
    FROM cajas
    WHERE estado='abierta'
    ORDER BY id DESC
    LIMIT 1
  `))[0];

  if (!caja) {
    throw new Error('No hay una caja abierta.');
  }

  await q(
    'SELECT cerrar_caja($1,$2)',
    [caja.id, contado]
  );

  const resultado = (await q(`
    SELECT monto_esperado,diferencia
    FROM cajas
    WHERE id=$1
  `, [caja.id]))[0];

  res.json({
    esperado: resultado.monto_esperado,
    diferencia: resultado.diferencia
  });
}));

// =========================================
// ESTADÍSTICAS Y REPORTES
// =========================================

app.get('/api/stats', h(async (req, res) => {
  res.json({
    d: await q(`
      SELECT
        to_char(dia,'YYYY-MM-DD') k,
        num_ventas,
        total
      FROM ventas_diarias
      ORDER BY dia DESC
      LIMIT 30
    `),

    m: await q(`
      SELECT
        to_char(mes,'YYYY-MM') k,
        num_ventas,
        total
      FROM ventas_mensuales
      ORDER BY mes DESC
      LIMIT 12
    `),

    a: await q(`
      SELECT anio::text k,num_ventas,total
      FROM ventas_anuales
      ORDER BY anio DESC
    `),

    c: await q(`
      SELECT
        'Administrador' k,
        COUNT(*) num_ventas,
        COALESCE(SUM(total),0) total
      FROM ventas
      WHERE fecha >= date_trunc(
        'month',
        now() AT TIME ZONE 'America/Bogota'
      ) AT TIME ZONE 'America/Bogota'
    `),

    p: await q(`
      SELECT
        INITCAP(metodo_pago) k,
        COUNT(*) num_ventas,
        SUM(total) total
      FROM ventas
      WHERE fecha >= date_trunc(
        'month',
        now() AT TIME ZONE 'America/Bogota'
      ) AT TIME ZONE 'America/Bogota'
      GROUP BY metodo_pago
      ORDER BY total DESC
    `),

    top: await q(`
      SELECT *
      FROM productos_mas_vendidos
      LIMIT 10
    `)
  });
}));

// =========================================
// ARCHIVOS PÚBLICOS
// =========================================

app.use(express.static('public'));

// =========================================
// INICIAR SERVIDOR
// =========================================

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log('Santrix POS listo en el puerto ' + PORT);
});
