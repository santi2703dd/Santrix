alter table ventas add column if not exists cajero text;
create table if not exists cajeros (
  id bigint generated always as identity primary key,
  nombre text not null,
  clave_hash text not null unique
);
