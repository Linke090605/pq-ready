-- PQ-Ready 监控服务的数据库结构。
--
-- 用法：Supabase 后台 → SQL Editor → 把整个文件贴进去 → Run。可以重复运行，已有的数据不会丢。
--
-- 网页里放的是公开的 publishable key，任何人都能拿它直接调数据库的接口。
-- 所以“谁能看到、改到哪些行”不能靠网页来管，要靠这里的行级安全策略（RLS）。
-- tests/test_schema.py 在一个真的 PostgreSQL 上把这些规则逐条试过。


-- ---------- 内测名单 ----------
-- 只有名单里的邮箱能用。名单只能在 Supabase 后台（Table Editor）里改。

create table if not exists public.invites (
  email    text primary key check (email = lower(email) and email like '%_@_%'),
  note     text,
  added_at timestamptz not null default now()
);

alter table public.invites enable row level security;  -- 一条策略都不给：登录用户和匿名访客都读不到、改不了
revoke all on public.invites from anon, authenticated;

-- 现在登录的这个人在不在名单里。邮箱要是验证过的。
create or replace function public.is_invited() returns boolean
  language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1
    from auth.users u
    join public.invites i on i.email = lower(u.email)
    where u.id = (select auth.uid()) and u.email_confirmed_at is not null
  )
$$;

revoke all on function public.is_invited() from public, anon;
grant execute on function public.is_invited() to authenticated;


-- ---------- 我的域名 ----------

create table if not exists public.domains (
  id         bigint generated always as identity primary key,
  user_id    uuid not null default auth.uid() references auth.users (id) on delete cascade,
  host       text not null,
  created_at timestamptz not null default now(),
  constraint domains_one_per_user unique (user_id, host),
  -- 只收小写的公网域名：至少两段，不收 IP 地址，不收 .local 这类只在内网有意义的名字
  constraint domains_host_format check (
    length(host) <= 253
    and host ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$'
    and host !~ '\.(local|localhost|localdomain|internal|intranet|lan|home|corp|test|example|invalid|onion|arpa)$'
  )
);

-- 每个账号最多 20 个域名
create or replace function public.domains_limit() returns trigger
  language plpgsql security definer set search_path = ''
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended(new.user_id::text, 0));  -- 同一个人同时添加时排队，数才数得准
  if (select count(*) from public.domains where user_id = new.user_id) >= 20 then
    raise exception 'domain_limit' using errcode = 'PQ001', hint = '每个账号最多 20 个域名';
  end if;
  return new;
end
$$;

revoke all on function public.domains_limit() from public, anon, authenticated;

drop trigger if exists domains_limit on public.domains;
create trigger domains_limit before insert on public.domains
  for each row execute function public.domains_limit();

alter table public.domains enable row level security;
revoke all on public.domains from anon, authenticated;
grant select, insert, delete on public.domains to authenticated;  -- 没有 update：加错了就删掉重加

-- 看和删都不要求还在名单里：被移出名单的人也能看到并删干净自己的数据。只有“加”要求在名单里。
drop policy if exists "看自己的域名" on public.domains;
create policy "看自己的域名" on public.domains for select to authenticated
  using (user_id = (select auth.uid()));

drop policy if exists "加自己的域名" on public.domains;
create policy "加自己的域名" on public.domains for insert to authenticated
  with check (user_id = (select auth.uid()) and (select public.is_invited()));

drop policy if exists "删自己的域名" on public.domains;
create policy "删自己的域名" on public.domains for delete to authenticated
  using (user_id = (select auth.uid()));
