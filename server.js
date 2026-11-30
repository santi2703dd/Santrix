const express = require('express');
const crypto = require('crypto');
const pg = require('pg');
const path = require('path');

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
  fn(req, res).catch(error => {
    console.error(error);
    res.status(400).json({ error: error.message });
  });

// =========================================
// VALIDACIONES DE CANTIDAD Y UNIDAD
// =========================================
const UNIDADES = ['unidad', 'kg', 'g'];

const leerUnidad = valor => {
  const unidad = String(valor || 'unidad').toLowerCase();
  if (!UNIDADES.includes(unidad)) {
    throw new Error('La unidad de medida debe ser unidad, kg o g.');
  }
  return unidad;
};

const cantidadValida = valor => {
  const n = Number(valor);
  return Number.isFinite(n) &&
    n > 0 &&
    n <= 999999999 &&
    Math.abs(n * 1000 - Math.round(n * 1000)) < 0.000001;
};

const leerCantidad = (valor, unidad = 'unidad', nombre = 'Cantidad') => {
  const n = Number(valor);
  if (!cantidadValida(valor)) {
    throw new Error(`${nombre} debe ser mayor que cero y tener máximo 3 decimales.`);
  }
  if ((unidad === 'unidad' || unidad === 'g') && !Number.isInteger(n)) {
    throw new Error(
      unidad === 'unidad'
        ? 'Los productos por unidad deben manejar cantidades enteras.'
        : 'Las cantidades en gramos deben ser números enteros.'
    );
  }
  return Number(n.toFixed(3));
};

const leerNoNegativo = (valor, nombre) => {
  const n = Number(valor);
  if (
    !Number.isFinite(n) ||
    n < 0 ||
    n > 999999999 ||
    Math.abs(n * 1000 - Math.round(n * 1000)) >= 0.000001
  ) {
    throw new Error(`${nombre} no es válido.`);
  }
  return Number(n.toFixed(3));
};

// =========================================
// AUTENTICACIÓN
// =========================================
const esMaestra = async clave => {
  const master = (await q("SELECT v FROM config WHERE k='master'"))[0];
  if (master) return master.v === sign(clave);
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

app.post('/api/login', h(async (req, res) => {
  const usuario = String(req.body.usuario || '').toUpperCase();
  const clave = String(req.body.clave || '');
  const adminUser = String(process.env.APP_USER || 'ADMIN').toUpperCase();

  if (usuario !== adminUser || !clave) {
    return res.status(403).json({ error: 'Usuario o clave incorrectos' });
  }
  if (!(await esMaestra(clave))) {
    return res.status(403).json({ error: 'Usuario o clave incorrectos' });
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

app.post('/api/logout', (req, res) => {
  res.setHeader('Set-Cookie', 's=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax');
  res.json({ ok: 1 });
});

app.use('/api', (req, res, next) => {
  const cookie = (req.headers.cookie || '').match(/s=(\d+)\.([\w-]+)\.([a-f0-9]+)/);

  if (cookie) {
    const timestamp = Number(cookie[1]);
    const payload = cookie[2];
    const signature = cookie[3];
    const expected = sign(timestamp + '.' + payload);

    const valid =
      timestamp <= Date.now() &&
      Date.now() - timestamp < 43200000 &&
      signature.length === expected.length &&
      crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));

    if (valid) {
      try {
        const nombre = Buffer.from(payload, 'base64url').toString();
        if (nombre === 'Administrador') {
          req.cajero = 'Administrador';
          return next();
        }
      } catch (error) {}
    }
  }
  res.status(401).json({ error: 'No autorizado' });
});

app.get('/api/yo', (req, res) => {
  res.json({ cajero: 'Administrador' });
});

// =========================================
// PRODUCTOS
// =========================================
app.get('/api/productos', h(async (req, res) => {
  res.json(await q(`
    SELECT *,
      COALESCE(unidad_medida, 'unidad') AS unidad_medida
    FROM productos
    WHERE activo = TRUE
    ORDER BY nombre
  `));
}));

app.post('/api/productos', h(async (req, res) => {
  const b = req.body;
  const nombre = String(b.nombre || '').trim();
  if (!nombre) throw new Error('El nombre del producto es obligatorio');

  const precio = Number(b.precio ?? 0);
  const costo = Number(b.costo ?? 0);

  if (![precio, costo].every(n => Number.isFinite(n) && n >= 0 && n <= 999999999)) {
    throw new Error('Precio o costo inválido.');
  }

  const unidad = leerUnidad(b.unidad_medida || 'unidad');
  const stock = leerNoNegativo(b.stock ?? 0, 'Stock');
  const minimo = leerNoNegativo(b.stock_minimo ?? 0, 'Stock mínimo');

  if ((unidad === 'unidad' || unidad === 'g') && (!Number.isInteger(stock) || !Number.isInteger(minimo))) {
    throw new Error(unidad === 'unidad' ? 'El stock de productos por unidad debe ser entero.' : 'El stock de productos en gramos debe ser entero.');
  }

  const values = [nombre, b.codigo_barras || null, b.atajo || null, precio, costo, stock, minimo, unidad];

  try {
    if (b.id) {
      await q(`
        UPDATE productos
        SET nombre=$1, codigo_barras=$2, atajo=$3, precio=$4, costo=$5, stock=$6, stock_minimo=$7, unidad_medida=$8
        WHERE id=$9
      `, [...values, b.id]);
    } else {
      await q(`
        INSERT INTO productos(nombre, codigo_barras, atajo, precio, costo, stock, stock_minimo, unidad_medida)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8)
      `, values);
    }
  } catch (error) {
    if (error.code === '23505') {
      throw new Error('Ese código de barras o atajo ya lo usa otro producto');
    }
    throw error;
  }
  res.json({ ok: 1 });
}));

app.delete('/api/productos/:id', h(async (req, res) => {
  await q(`
    UPDATE productos
    SET activo=FALSE, codigo_barras=NULL, atajo=NULL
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
            'id', i.id,
            'nombre', p.nombre,
            'cantidad', i.cantidad,
            'precio', i.precio_unitario,
            'unidad_medida', COALESCE(p.unidad_medida,'unidad')
          ) ORDER BY i.id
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
    VALUES('Cuenta ' || (COALESCE((SELECT MAX(id) FROM cuentas), 0) + 1))
    RETURNING id
  `))[0];
  res.json(cuenta);
}));

app.post('/api/cuentas/:id/nombre', h(async (req, res) => {
  const nombre = String(req.body.nombre || '').trim();
  if (!nombre) throw new Error('El nombre no puede estar vacío.');

  await q(`
    UPDATE cuentas SET nombre=$1 WHERE id=$2 AND estado='abierta'
  `, [nombre, req.params.id]);
  
  res.json({ ok: 1 });
}));

// =========================================
// VACIAR CUENTA (BORRAR ITEMS Y DEVOLVER STOCK)
// =========================================
app.delete('/api/cuentas/:id/items', h(async (req, res) => {
  await tx(async client => {
    // 1. Obtener todos los items de esta cuenta para saber cuánto devolver
    const items = await client.query('SELECT producto_id, cantidad FROM cuenta_items WHERE cuenta_id=$1', [req.params.id]);
    
    // 2. Devolver el stock a cada producto
    for (const item of items.rows) {
      await client.query('UPDATE productos SET stock=stock+$1::numeric WHERE id=$2', [item.cantidad, item.producto_id]);
    }
    
    // 3. Borrar los items de la cuenta
    await client.query('DELETE FROM cuenta_items WHERE cuenta_id=$1', [req.params.id]);
  });
  res.json({ ok: 1 });
}));

// =========================================
// AGREGAR PRODUCTOS A CUENTAS (RESTA STOCK)
// =========================================
app.post('/api/cuentas/:id/agregar', h(async (req, res) => {
  await tx(async client => {
    const cuenta = await client.query(`
      SELECT id FROM cuentas WHERE id=$1 AND estado='abierta' FOR UPDATE
    `, [req.params.id]);

    if (!cuenta.rowCount) throw new Error('La cuenta ya no está abierta.');

    const producto = await client.query(`
      SELECT id, nombre, stock, precio, COALESCE(unidad_medida,'unidad') AS unidad_medida
      FROM productos WHERE id=$1 AND activo=TRUE FOR UPDATE
    `, [req.body.producto_id]);

    if (!producto.rowCount) throw new Error('El producto no existe o está inactivo.');

    const p = producto.rows[0];
    const cantidad = leerCantidad(req.body.cantidad ?? 1, p.unidad_medida);

    const item = await client.query(`
      SELECT id,cantidad FROM cuenta_items WHERE cuenta_id=$1 AND producto_id=$2 FOR UPDATE
    `, [req.params.id, req.body.producto_id]);

    const actual = item.rowCount ? Number(item.rows[0].cantidad) : 0;
    const nueva = Number((actual + cantidad).toFixed(3));

    if (nueva > Number(p.stock) + 0.0000001) {
      throw new Error(`Stock insuficiente de "${p.nombre}". Disponible: ${p.stock} ${p.unidad_medida}.`);
    }

    // RESTO EL STOCK AL PRODUCTO
    await client.query('UPDATE productos SET stock=stock-$1::numeric WHERE id=$2', [cantidad, req.body.producto_id]);

    if (item.rowCount) {
      await client.query('UPDATE cuenta_items SET cantidad=$2 WHERE id=$1', [item.rows[0].id, nueva]);
    } else {
      await client.query(`
        INSERT INTO cuenta_items(cuenta_id, producto_id, cantidad, precio_unitario)
        VALUES($1,$2,$3,$4)
      `, [req.params.id, req.body.producto_id, cantidad, p.precio]);
    }
  });
  res.json({ ok: 1 });
}));

// =========================================
// MODIFICAR CANTIDADES (RESTA O SUMA STOCK)
// =========================================
app.post('/api/items/:id', h(async (req, res) => {
  const esAbsoluta = Object.prototype.hasOwnProperty.call(req.body, 'cantidad');
  const delta = Number(req.body.delta);

  await tx(async client => {
    const item = await client.query(`
      SELECT i.id, i.cuenta_id, i.producto_id, i.cantidad, p.stock, COALESCE(p.unidad_medida,'unidad') AS unidad_medida
      FROM cuenta_items i
      JOIN productos p ON p.id=i.producto_id
      JOIN cuentas c ON c.id=i.cuenta_id
      WHERE i.id=$1 AND c.estado='abierta'
      FOR UPDATE OF i,p
    `, [req.params.id]);

    if (!item.rowCount) throw new Error('El producto ya no está en la cuenta.');

    const i = item.rows[0];
    const nueva = esAbsoluta
      ? leerNoNegativo(req.body.cantidad, 'Cantidad')
      : Number((Number(i.cantidad) + delta).toFixed(3));

    if (!Number.isFinite(nueva) || nueva < 0) throw new Error('La cantidad no es válida.');

    const diferencia = nueva - Number(i.cantidad);

    // Si el cajero está AUMENTANDO la cantidad, validamos que haya stock
    if (diferencia > 0 && diferencia > Number(i.stock) + 0.0000001) {
      throw new Error(`Stock insuficiente. Disponible: ${i.stock} ${i.unidad_medida}.`);
    }

    // Ajustamos el stock en la tabla productos
    if (diferencia !== 0) {
      await client.query('UPDATE productos SET stock=stock-$1::numeric WHERE id=$2', [diferencia, i.producto_id]);
    }

    if (nueva === 0) {
      await client.query('DELETE FROM cuenta_items WHERE id=$1', [i.id]);
    } else {
      leerCantidad(nueva, i.unidad_medida);
      await client.query('UPDATE cuenta_items SET cantidad=$2 WHERE id=$1', [i.id, nueva]);
    }
  });
  res.json({ ok: 1 });
}));

// =========================================
// FACTURAR (YA NO TOCA EL STOCK, SOLO COBRA)
// =========================================
app.post('/api/cuentas/:id/cobrar', h(async (req, res) => {
  const metodo = String(req.body.metodo || '');
  const pagado = Number(req.body.pagado || 0);

  if (!['efectivo', 'nequi'].includes(metodo)) {
    throw new Error('Método de pago inválido.');
  }

  const ventaId = await tx(async client => {
    const cuenta = await client.query(`
      SELECT id FROM cuentas WHERE id=$1 AND estado='abierta' FOR UPDATE
    `, [req.params.id]);

    if (!cuenta.rowCount) throw new Error('La cuenta no existe o ya fue cerrada.');

    const items = await client.query(`
      SELECT i.id, i.producto_id, i.cantidad, i.precio_unitario, p.nombre, p.stock, COALESCE(p.unidad_medida,'unidad') AS unidad_medida
      FROM cuenta_items i
      JOIN productos p ON p.id=i.producto_id
      WHERE i.cuenta_id=$1
      FOR UPDATE OF i,p
    `, [req.params.id]);

    if (!items.rowCount) throw new Error('La cuenta no tiene productos.');

    let total = 0;
    for (const item of items.rows) {
      total += Number(item.cantidad) * Number(item.precio_unitario);
    }

    if (metodo === 'efectivo' && pagado < total) throw new Error('Dinero insuficiente.');

    // SE ELIMINÓ EL BUCLE QUE RESTABA EL STOCK AQUÍ

    const result = await client.query('SELECT cobrar_cuenta($1,$2,$3) AS venta_id', [req.params.id, metodo, pagado]);
    return result.rows[0].venta_id;
  });

  res.json({ ok: 1, venta_id: ventaId });
}));

// =========================================
// HISTORIAL Y DEVOLUCIONES
// =========================================
app.get('/api/ventas', h(async (req, res) => {
  res.json(await q(`
    SELECT 
      v.id, v.fecha, v.metodo_pago, v.total, v.cajero, v.estado, v.devuelta_en,
      COALESCE(
        json_agg(
          json_build_object(
            'nombre', i.nombre_producto,
            'cantidad', i.cantidad,
            'subtotal', i.subtotal
          ) ORDER BY i.id
        ) FILTER (WHERE i.id IS NOT NULL),
        '[]'
      ) AS items
    FROM ventas v
    LEFT JOIN venta_items i ON i.venta_id = v.id
    GROUP BY v.id
    ORDER BY v.fecha DESC
  `));
}));

app.post('/api/ventas/:id/devolver', h(async (req, res) => {
  const clave = String(req.body.clave || '');
  
  if (!(await esMaestra(clave))) {
    throw new Error('Contraseña de administrador incorrecta.');
  }

  await tx(async client => {
    const venta = await client.query(
      "SELECT estado FROM ventas WHERE id=$1 FOR UPDATE", 
      [req.params.id]
    );

    if (!venta.rowCount) throw new Error('La venta no existe.');
    if (venta.rows[0].estado === 'devuelta') throw new Error('Esta venta ya fue devuelta anteriormente.');

    await client.query(`
      UPDATE ventas 
      SET estado='devuelta', devuelta_en=NOW() 
      WHERE id=$1
    `, [req.params.id]);

    const items = await client.query(
      "SELECT producto_id, cantidad FROM venta_items WHERE venta_id=$1",
      [req.params.id]
    );

    for (const item of items.rows) {
      if (item.producto_id) {
        await client.query(
          "UPDATE productos SET stock = stock + $1::numeric WHERE id = $2",
          [item.cantidad, item.producto_id]
        );
      }
    }
  });

  res.json({ ok: 1 });
}));

// =========================================
// ELIMINAR CUENTA (ANULAR Y DEVOLVER STOCK)
// =========================================
app.delete('/api/cuentas/:id', h(async (req, res) => {
  await tx(async client => {
    // 1. Devolver stock de los productos antes de borrar
    const items = await client.query('SELECT producto_id, cantidad FROM cuenta_items WHERE cuenta_id=$1', [req.params.id]);
    for (const item of items.rows) {
      await client.query('UPDATE productos SET stock=stock+$1::numeric WHERE id=$2', [item.cantidad, item.producto_id]);
    }

    // 2. Borrar items y la cuenta
    await client.query('DELETE FROM cuenta_items WHERE cuenta_id=$1', [req.params.id]);
    await client.query("DELETE FROM cuentas WHERE id=$1 AND estado='abierta'", [req.params.id]);
  });
  res.json({ ok: 1 });
}));

// =========================================
// CAMBIAR CLAVE
// =========================================
app.post('/api/clave', h(async (req, res) => {
  const claveActual = String(req.body.actual || '');
  const claveNueva = await claveValida(req.body.nueva);

  if (!(await esMaestra(claveActual))) throw new Error('La clave actual es incorrecta.');

  await q(`
    INSERT INTO config(k,v) VALUES('master',$1)
    ON CONFLICT(k) DO UPDATE SET v=EXCLUDED.v
  `, [claveNueva]);

  res.json({ ok: 1 });
}));

// =========================================
// CAJA
// =========================================
app.get('/api/caja', h(async (req, res) => {
  const rows = await q(`
    SELECT c.*,
      COALESCE((SELECT SUM(total) FROM ventas WHERE caja_id = c.id AND metodo_pago = 'efectivo'), 0) AS ventas,
      COALESCE((SELECT SUM(total) FROM ventas WHERE caja_id = c.id AND metodo_pago = 'nequi'), 0) AS nequi
    FROM cajas c
    WHERE estado = 'abierta'
    ORDER BY id DESC
    LIMIT 1
  `);
  res.json(rows[0] || null);
}));

app.post('/api/caja/abrir', h(async (req, res) => {
  const monto = Number(req.body.monto || 0);
  if (!Number.isFinite(monto) || monto < 0) throw new Error('Monto inicial inválido.');

  const abierta = (await q("SELECT id FROM cajas WHERE estado='abierta' LIMIT 1"))[0];
  if (abierta) throw new Error('Ya existe una caja abierta.');

  const result = await q(`
    INSERT INTO cajas(monto_inicial, estado, abierta_en)
    VALUES($1, 'abierta', NOW())
    RETURNING id
  `, [monto]);

  res.json(result[0]);
}));

app.post('/api/caja/cerrar', h(async (req, res) => {
  const contado = Number(req.body.contado);
  if (!Number.isFinite(contado) || contado < 0) throw new Error('El valor contado no es válido.');

  const result = await tx(async client => {
    const caja = await client.query(`
      SELECT c.*,
        COALESCE((SELECT SUM(total) FROM ventas WHERE caja_id=c.id AND metodo_pago='efectivo'),0) AS ventas,
        COALESCE((SELECT SUM(total) FROM ventas WHERE caja_id=c.id AND metodo_pago='nequi'),0) AS nequi
      FROM cajas c
      WHERE estado='abierta'
      ORDER BY id DESC
      LIMIT 1
      FOR UPDATE
    `);

    if (!caja.rowCount) throw new Error('No hay una caja abierta.');

    const c = caja.rows[0];
    const esperado = Number(c.monto_inicial) + Number(c.ventas);
    const diferencia = contado - esperado;

    await client.query(`
      UPDATE cajas
      SET estado='cerrada',
          cerrada_en=NOW(),
          monto_esperado=$1,
          monto_contado=$2,
          diferencia=$3
      WHERE id=$4
    `, [esperado, contado, diferencia, c.id]);

    return { esperado, contado, diferencia };
  });

  res.json(result);
}));

// =========================================
// ESTADÍSTICAS
// =========================================
app.get('/api/stats', h(async (req, res) => {
  const [d, m, a, c, p, top] = await Promise.all([
    q(`
      SELECT TO_CHAR(fecha::date, 'DD/MM/YYYY') AS k, COUNT(*)::int AS num_ventas, SUM(total) AS total
      FROM ventas WHERE fecha::date = CURRENT_DATE GROUP BY fecha::date ORDER BY fecha::date DESC
    `),
    q(`
      SELECT TO_CHAR(DATE_TRUNC('month', fecha), 'MM/YYYY') AS k, COUNT(*)::int AS num_ventas, SUM(total) AS total
      FROM ventas WHERE DATE_TRUNC('month', fecha) = DATE_TRUNC('month', CURRENT_DATE) GROUP BY DATE_TRUNC('month', fecha) ORDER BY DATE_TRUNC('month', fecha)
    `),
    q(`
      SELECT TO_CHAR(DATE_TRUNC('year', fecha), 'YYYY') AS k, COUNT(*)::int AS num_ventas, SUM(total) AS total
      FROM ventas WHERE DATE_TRUNC('year', fecha) = DATE_TRUNC('year', CURRENT_DATE) GROUP BY DATE_TRUNC('year', fecha) ORDER BY DATE_TRUNC('year', fecha)
    `),
    q(`
      SELECT cajero AS k, COUNT(*)::int AS num_ventas, SUM(total) AS total
      FROM ventas GROUP BY cajero ORDER BY total DESC
    `),
    q(`
      SELECT metodo_pago AS k, COUNT(*)::int AS num_ventas, SUM(total) AS total
      FROM ventas GROUP BY metodo_pago ORDER BY total DESC
    `),
    q(`
      SELECT nombre_producto AS nombre, SUM(cantidad) AS cantidad, SUM(subtotal) AS total
      FROM venta_items GROUP BY nombre_producto ORDER BY total DESC LIMIT 10
    `)
  ]);

  res.json({ d, m, a, c, p, top });
}));

// =========================================
// ARCHIVOS Y SERVIDOR
// =========================================
app.use(express.static('public'));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`SANTRIX POS funcionando en puerto ${PORT}`);
});
