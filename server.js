// =========================================
// HISTORIAL Y DEVOLUCIONES
// =========================================
// =========================================
// HISTORIAL Y DEVOLUCIONES
// =========================================

// 1. Obtener todas las ventas (con sus items)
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

// 2. Procesar la devolución de una venta
app.post('/api/ventas/:id/devolver', h(async (req, res) => {
  const clave = String(req.body.clave || '');
  
  // Verificamos que la clave ingresada sea la maestra
  if (!(await esMaestra(clave))) {
    throw new Error('Contraseña de administrador incorrecta.');
  }

  await tx(async client => {
    // Buscamos la venta y bloqueamos para que nadie más la toque
    const venta = await client.query(
      "SELECT estado FROM ventas WHERE id=$1 FOR UPDATE", 
      [req.params.id]
    );

    if (!venta.rowCount) {
      throw new Error('La venta no existe.');
    }
    if (venta.rows[0].estado === 'devuelta') {
      throw new Error('Esta venta ya fue devuelta anteriormente.');
    }

    // 1. Cambiamos el estado de la venta
    await client.query(`
      UPDATE ventas 
      SET estado='devuelta', devuelta_en=NOW() 
      WHERE id=$1
    `, [req.params.id]);

    // 2. Devolvemos el stock a los productos
    const items = await client.query(
      "SELECT producto_id, cantidad FROM venta_items WHERE venta_id=$1",
      [req.params.id]
    );

    for (const item of items.rows) {
      if (item.producto_id) {
        await client.query(
          "UPDATE productos SET stock = stock + $1 WHERE id = $2",
          [item.cantidad, item.producto_id]
        );
      }
    }
  });

  res.json({ ok: 1 });
}));


function pedirClave(titulo){
 return new Promise(res=>{
  const w=document.createElement('div');
  w.style.cssText='position:fixed;inset:0;background:#000a;display:grid;place-items:center;z-index:9998;padding:16px';
  w.innerHTML=`<div class="card" style="width:min(100%,380px);margin:0"><b>${titulo}</b><p class="m">Ingresa la contraseña de administrador para continuar.</p><input id="pwd" type="password" style="width:100%" autocomplete="off"><div class="action-row" style="margin-top:14px;justify-content:flex-end"><button id="pc">Cancelar</button><button class="p" id="po">Confirmar</button></div></div>`;
  document.body.appendChild(w);
  const i=w.querySelector('#pwd');i.focus();
  const fin=v=>{w.remove();res(v)};
  w.querySelector('#pc').onclick=()=>fin(null);
  w.querySelector('#po').onclick=()=>fin(i.value);
  i.onkeydown=e=>{if(e.key==='Enter')fin(i.value);if(e.key==='Escape')fin(null)};
 });
}

async function hist(){
 try{
  const V=await api('/ventas');
  $('#v').innerHTML=V.length?V.map(v=>{
   const dev=v.estado==='devuelta';
   return `<div class="card"><div class="form-row" style="justify-content:space-between"><b>Venta #${v.id}</b><span class="m">${new Date(v.fecha).toLocaleString('es-CO')}</span></div>
   <p class="hint">${v.metodo_pago} · ${v.cajero}${dev?` · <span style="color:var(--red)">DEVUELTA el ${new Date(v.devuelta_en).toLocaleString('es-CO')}</span>`:''}</p>
   <table><tr><th>Producto</th><th>Cantidad</th><th class="r">Subtotal</th></tr>${v.items.map(i=>`<tr><td>${i.nombre}</td><td>${Number(i.cantidad)}</td><td class="r">${fmt(i.subtotal)}</td></tr>`).join('')}</table>
   <div class="form-row" style="justify-content:space-between;margin-top:10px"><span class="big" style="${dev?'text-decoration:line-through;color:var(--muted)':''}">${fmt(v.total)}</span>${dev?'':`<button onclick="devolver(${v.id})">Devolver venta</button>`}</div></div>`;
  }).join(''):'<div class="card empty">Todavía no hay ventas.</div>';
 }catch(e){alert(e.message)}
}

async function devolver(id){
 const clave=await pedirClave('Devolver venta #'+id);
 if(clave===null)return;
 try{await api(`/ventas/${id}/devolver`,'POST',{clave});await load();hist()}
 catch(e){alert(e.message)}
}
