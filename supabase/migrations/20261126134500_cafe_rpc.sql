begin;

create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

create schema if not exists cafe_private;
revoke all on schema cafe_private from public, anon, authenticated;

create table if not exists cafe_private.pin_credentials (
  role text primary key check (role in ('cashier', 'admin')),
  pin_hash text not null,
  updated_at timestamptz not null default now()
);

create table if not exists cafe_private.pin_attempts (
  client_key text primary key,
  failed_attempts integer not null default 0,
  locked_until timestamptz,
  updated_at timestamptz not null default now()
);

revoke all on cafe_private.pin_credentials from public, anon, authenticated;
revoke all on cafe_private.pin_attempts from public, anon, authenticated;

create or replace function public.set_cafe_pin(p_role text, p_pin text)
returns void
language plpgsql
security definer
set search_path = pg_catalog, cafe_private, extensions
as $$
declare
  v_pin text;
begin
  if session_user <> 'postgres' then
    raise exception 'Only the database owner can set cafe PINs';
  end if;

  if p_role not in ('cashier', 'admin') then
    raise exception 'Unsupported cafe role';
  end if;

  v_pin := translate(
    coalesce(p_pin, ''),
    '٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹',
    '01234567890123456789'
  );
  if v_pin !~ '^[0-9]{4}$' then
    raise exception 'PIN must contain exactly four digits';
  end if;

  if exists (
    select 1
    from cafe_private.pin_credentials c
    where c.role <> p_role
      and crypt(v_pin, c.pin_hash) = c.pin_hash
  ) then
    raise exception 'Cashier and admin PINs must be different';
  end if;

  insert into cafe_private.pin_credentials(role, pin_hash, updated_at)
  values (p_role, crypt(v_pin, gen_salt('bf', 12)), now())
  on conflict (role) do update
    set pin_hash = excluded.pin_hash,
        updated_at = excluded.updated_at;
end;
$$;

revoke all on function public.set_cafe_pin(text, text) from public, anon, authenticated;
grant execute on function public.set_cafe_pin(text, text) to postgres;

create or replace function public.cafe_api(
  p_pin text,
  p_action text,
  p_payload jsonb default '{}'::jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, cafe_private, extensions
as $$
declare
  v_pin text;
  v_role text;
  v_headers jsonb;
  v_client_key text;
  v_failures integer;
  v_locked_until timestamptz;
  v_orders jsonb;
  v_items jsonb;
  v_report_today jsonb;
  v_report_last_hour jsonb;
  v_report_avg numeric;
  v_by_table jsonb;
  v_by_hour jsonb;
  v_payload jsonb := coalesce(p_payload, '{}'::jsonb);
  v_item jsonb;
  v_item_id bigint;
  v_order_id uuid;
  v_status text;
  v_affected integer;
begin
  v_pin := translate(
    coalesce(p_pin, ''),
    '٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹',
    '01234567890123456789'
  );
  if v_pin !~ '^[0-9]{4}$' then
    return jsonb_build_object('ok', false, 'error', 'invalid_pin');
  end if;

  v_headers := coalesce(
    nullif(current_setting('request.headers', true), ''),
    '{}'
  )::jsonb;
  v_client_key := coalesce(
    nullif(split_part(coalesce(
      v_headers->>'cf-connecting-ip',
      v_headers->>'x-real-ip',
      v_headers->>'x-forwarded-for',
      ''
    ), ',', 1), ''),
    'unknown'
  );

  insert into cafe_private.pin_attempts(client_key)
  values (v_client_key)
  on conflict (client_key) do nothing;

  select a.failed_attempts, a.locked_until
    into v_failures, v_locked_until
  from cafe_private.pin_attempts a
  where a.client_key = v_client_key
  for update;

  if v_locked_until is not null and v_locked_until > now() then
    return jsonb_build_object('ok', false, 'error', 'invalid_pin');
  end if;

  select c.role into v_role
  from cafe_private.pin_credentials c
  where crypt(v_pin, c.pin_hash) = c.pin_hash
  limit 1;

  if v_role is null then
    v_failures := case
      when v_locked_until is not null and v_locked_until <= now() then 1
      else v_failures + 1
    end;
    update cafe_private.pin_attempts
      set failed_attempts = v_failures,
          locked_until = case
            when v_failures >= 5 then now() + interval '15 minutes'
            else null
          end,
          updated_at = now()
    where client_key = v_client_key;
    return jsonb_build_object('ok', false, 'error', 'invalid_pin');
  end if;

  update cafe_private.pin_attempts
    set failed_attempts = 0, locked_until = null, updated_at = now()
  where client_key = v_client_key;

  if p_action = 'ping' then
    return jsonb_build_object('ok', true, 'role', v_role);
  end if;

  if (v_role = 'cashier' and p_action not in ('orders', 'set_status'))
     or (v_role = 'admin' and p_action not in ('report', 'menu_list', 'menu_save', 'menu_delete')) then
    return jsonb_build_object('ok', false, 'error', 'not_authorized');
  end if;

  if p_action = 'orders' and v_role = 'cashier' then
    select coalesce(jsonb_agg(to_jsonb(o) order by o.created_at desc), '[]'::jsonb)
      into v_orders
    from public.orders o;

    select coalesce(jsonb_agg(to_jsonb(i)), '[]'::jsonb)
      into v_items
    from public.order_items i
    where exists (
      select 1 from public.orders o where o.id = i.order_id
    );

    return jsonb_build_object('ok', true, 'orders', v_orders, 'items', v_items);
  elsif p_action = 'set_status' and v_role = 'cashier' then
    v_order_id := nullif(v_payload->>'id', '')::uuid;
    v_status := v_payload->>'status';
    if v_status not in ('ready', 'paid') then
      return jsonb_build_object('ok', false, 'error', 'invalid_status');
    end if;

    execute format('update public.orders set status = %L where id = $1', v_status)
      using v_order_id;
    get diagnostics v_affected = row_count;
    return jsonb_build_object('ok', v_affected = 1);
  elsif p_action = 'report' and v_role = 'admin' then
    select jsonb_build_object(
      'total', coalesce(sum(o.total), 0),
      'orders', count(*)
    ) into v_report_today
    from public.orders o
    where o.created_at >= date_trunc('day', now());

    select jsonb_build_object(
      'total', coalesce(sum(o.total), 0),
      'orders', count(*)
    ) into v_report_last_hour
    from public.orders o
    where o.created_at >= now() - interval '1 hour';

    select coalesce(round(avg(o.total)::numeric, 2), 0)
      into v_report_avg
    from public.orders o
    where o.created_at >= date_trunc('day', now());

    select coalesce(jsonb_object_agg(
      q.table_number::text,
      jsonb_build_object('orders', q.orders, 'total', q.total)
    ), '{}'::jsonb) into v_by_table
    from (
      select o.table_number, count(*) as orders, coalesce(sum(o.total), 0) as total
      from public.orders o
      where o.created_at >= date_trunc('day', now())
      group by o.table_number
    ) q;

    select coalesce(jsonb_object_agg(
      q.hour::text,
      jsonb_build_object('orders', q.orders, 'total', q.total)
    ), '{}'::jsonb) into v_by_hour
    from (
      select extract(hour from o.created_at)::integer as hour,
             count(*) as orders,
             coalesce(sum(o.total), 0) as total
      from public.orders o
      where o.created_at >= date_trunc('day', now())
      group by extract(hour from o.created_at)::integer
    ) q;

    return jsonb_build_object(
      'ok', true,
      'today', v_report_today,
      'last_hour', v_report_last_hour,
      'avg_order', v_report_avg,
      'by_table', v_by_table,
      'by_hour', v_by_hour
    );
  elsif p_action = 'menu_list' and v_role = 'admin' then
    select coalesce(jsonb_agg(to_jsonb(m) order by m.sort_order, m.id), '[]'::jsonb)
      into v_items
    from public.menu_items m;
    return jsonb_build_object('ok', true, 'items', v_items);
  elsif p_action = 'menu_save' and v_role = 'admin' then
    v_item := coalesce(v_payload->'item', '{}'::jsonb);
    if nullif(v_item->>'name_ar', '') is null
       or nullif(v_item->>'name_en', '') is null then
      return jsonb_build_object('ok', false, 'error', 'invalid_item');
    end if;

    if nullif(v_item->>'id', '') is null then
      insert into public.menu_items(name_ar, name_en, price, sort_order, active)
      values (
        v_item->>'name_ar',
        v_item->>'name_en',
        coalesce(nullif(v_item->>'price', '')::numeric, 0),
        coalesce(nullif(v_item->>'sort_order', '')::integer, 0),
        coalesce(nullif(v_item->>'active', '')::boolean, true)
      )
      returning id into v_item_id;
    else
      v_item_id := (v_item->>'id')::bigint;
      update public.menu_items
      set name_ar = v_item->>'name_ar',
          name_en = v_item->>'name_en',
          price = coalesce(nullif(v_item->>'price', '')::numeric, 0),
          sort_order = coalesce(nullif(v_item->>'sort_order', '')::integer, 0),
          active = coalesce(nullif(v_item->>'active', '')::boolean, true)
      where id = v_item_id;
      get diagnostics v_affected = row_count;
      if v_affected = 0 then
        return jsonb_build_object('ok', false, 'error', 'not_found');
      end if;
    end if;

    return jsonb_build_object('ok', true, 'id', v_item_id);
  elsif p_action = 'menu_delete' and v_role = 'admin' then
    v_item_id := nullif(v_payload->>'id', '')::bigint;
    delete from public.menu_items where id = v_item_id;
    get diagnostics v_affected = row_count;
    return jsonb_build_object('ok', v_affected = 1);
  end if;

  return jsonb_build_object('ok', false, 'error', 'unsupported_action');
end;
$$;

revoke all on function public.cafe_api(text, text, jsonb) from public;
grant execute on function public.cafe_api(text, text, jsonb) to anon, authenticated;

commit;

-- After applying this migration in Supabase SQL Editor, set both PINs privately:
-- select public.set_cafe_pin('cashier', '<cashier pin>');
-- select public.set_cafe_pin('admin', '<admin pin>');
