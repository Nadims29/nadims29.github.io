-- Projeto Maratona PoA v2 — execute uma única vez no SQL Editor do Supabase.
create extension if not exists pgcrypto;

create table if not exists public.marathon_projects (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  invite_code text not null unique,
  created_by uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.project_members (
  project_id uuid not null references public.marathon_projects(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (project_id, user_id),
  unique (user_id)
);

create table if not exists public.training_data (
  user_id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default 'Participante',
  payload jsonb not null default '{"settings":{"raceDate":"","raceName":"","goalTime":"04:59:00"},"logs":{},"strength":[]}'::jsonb,
  updated_at timestamptz not null default now()
);

alter table public.marathon_projects enable row level security;
alter table public.project_members enable row level security;

alter table public.training_data enable row level security;

-- Helpers SECURITY DEFINER evitam recursão entre políticas RLS das tabelas de membros.
create or replace function public.is_project_member(target_project uuid)
returns boolean language sql stable security definer set search_path=public
as $$
  select exists(select 1 from public.project_members
                where project_id=target_project and user_id=auth.uid());
$$;

create or replace function public.shares_project_with(target_user uuid)
returns boolean language sql stable security definer set search_path=public
as $$
  select exists(
    select 1 from public.project_members mine
    join public.project_members theirs on theirs.project_id=mine.project_id
    where mine.user_id=auth.uid() and theirs.user_id=target_user
  );
$$;

grant execute on function public.is_project_member(uuid) to authenticated;
grant execute on function public.shares_project_with(uuid) to authenticated;

drop policy if exists "members can read their project" on public.marathon_projects;
create policy "members can read their project" on public.marathon_projects
for select to authenticated using (
  public.is_project_member(marathon_projects.id)
);

drop policy if exists "members can see membership" on public.project_members;
create policy "members can see membership" on public.project_members
for select to authenticated using (
  public.is_project_member(project_members.project_id)
);

drop policy if exists "user can read own training data" on public.training_data;
create policy "user can read own training data" on public.training_data
for select to authenticated using (
  user_id = auth.uid() or public.shares_project_with(training_data.user_id)
);

drop policy if exists "user can insert own training data" on public.training_data;
create policy "user can insert own training data" on public.training_data
for insert to authenticated with check (user_id = auth.uid());

drop policy if exists "user can update own training data" on public.training_data;
create policy "user can update own training data" on public.training_data
for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

create or replace function public.create_marathon_project(project_name text default 'Projeto Maratona PoA')
returns table(id uuid, name text, invite_code text)
language plpgsql security definer set search_path = public
as $$
declare new_id uuid; new_code text;
begin
  if auth.uid() is null then raise exception 'Autenticação necessária.'; end if;
  if exists(select 1 from public.project_members where user_id = auth.uid()) then
    raise exception 'Sua conta já participa de um projeto.';
  end if;
  new_code := upper(substr(encode(gen_random_bytes(8), 'hex'), 1, 8));
  insert into public.marathon_projects(name, invite_code, created_by)
  values (coalesce(nullif(project_name,''),'Projeto Maratona PoA'), new_code, auth.uid())
  returning marathon_projects.id into new_id;
  insert into public.project_members(project_id,user_id) values(new_id,auth.uid());
  return query select p.id,p.name,p.invite_code from public.marathon_projects p where p.id=new_id;
end;
$$;

create or replace function public.join_marathon_project(invite_code_input text)
returns uuid
language plpgsql security definer set search_path = public
as $$
declare target_id uuid; member_count integer;
begin
  if auth.uid() is null then raise exception 'Autenticação necessária.'; end if;
  if exists(select 1 from public.project_members where user_id = auth.uid()) then
    raise exception 'Sua conta já participa de um projeto.';
  end if;
  select id into target_id from public.marathon_projects
  where invite_code = upper(trim(invite_code_input));
  if target_id is null then raise exception 'Código de convite inválido.'; end if;
  select count(*) into member_count from public.project_members where project_id=target_id;
  if member_count >= 2 then raise exception 'Este projeto já atingiu o limite de dois participantes.'; end if;
  insert into public.project_members(project_id,user_id) values(target_id,auth.uid());
  return target_id;
end;
$$;

create or replace function public.get_marathon_project_results()
returns table(user_id uuid, display_name text, payload jsonb, updated_at timestamptz)
language sql stable security definer set search_path = public
as $$
  select td.user_id, td.display_name, td.payload, td.updated_at
  from public.training_data td
  join public.project_members theirs on theirs.user_id=td.user_id
  where theirs.project_id in (
    select mine.project_id from public.project_members mine where mine.user_id=auth.uid()
  )
  and auth.uid() is not null;
$$;

grant usage on schema public to authenticated;
grant select on public.marathon_projects, public.project_members, public.training_data to authenticated;
grant insert, update on public.training_data to authenticated;
grant execute on function public.create_marathon_project(text) to authenticated;
grant execute on function public.join_marathon_project(text) to authenticated;
grant execute on function public.get_marathon_project_results() to authenticated;
