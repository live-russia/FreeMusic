-- FreeMusic: Supabase schema
-- Run the complete script in Supabase Dashboard -> SQL Editor.
-- Keep RLS enabled. Never put the service_role/secret key in the HTML app.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  handle text not null unique,
  display_name text not null default 'FreeMusic user',
  music_visibility text not null default 'public'
    check (music_visibility in ('public','friends','private')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint handle_format check (handle ~ '^[a-zA-Z0-9_]{3,24}$')
);

create table if not exists public.friendships (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references public.profiles(id) on delete cascade,
  addressee_id uuid not null references public.profiles(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','accepted')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint no_self_friend check (requester_id <> addressee_id),
  constraint unique_friend_pair unique(requester_id, addressee_id)
);

create table if not exists public.favorites (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  track_id text not null,
  track_data jsonb not null,
  created_at timestamptz not null default now(),
  unique(user_id, track_id)
);

create index if not exists profiles_handle_lower_idx on public.profiles (lower(handle));
create index if not exists friendships_requester_idx on public.friendships(requester_id);
create index if not exists friendships_addressee_idx on public.friendships(addressee_id);
create index if not exists favorites_user_idx on public.favorites(user_id);

create or replace function public.set_updated_at()
returns trigger language plpgsql as $$
begin new.updated_at = now(); return new; end;
$$;

drop trigger if exists profiles_updated_at on public.profiles;
create trigger profiles_updated_at before update on public.profiles
for each row execute function public.set_updated_at();

drop trigger if exists friendships_updated_at on public.friendships;
create trigger friendships_updated_at before update on public.friendships
for each row execute function public.set_updated_at();

-- Used by RLS policies; SECURITY DEFINER avoids recursive RLS evaluation.
create or replace function public.are_friends(user_a uuid, user_b uuid)
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.friendships f
    where f.status = 'accepted'
      and ((f.requester_id = user_a and f.addressee_id = user_b)
        or (f.requester_id = user_b and f.addressee_id = user_a))
  );
$$;

revoke all on function public.are_friends(uuid,uuid) from public;
grant execute on function public.are_friends(uuid,uuid) to authenticated;

-- Create a profile automatically after Supabase Auth creates an account.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  candidate text;
begin
  candidate := lower(regexp_replace(coalesce(new.raw_user_meta_data->>'display_name', split_part(new.email,'@',1), 'user'), '[^a-zA-Z0-9_]', '', 'g'));
  candidate := left(candidate, 15);
  if length(candidate) < 3 then candidate := 'user'; end if;
  candidate := candidate || '_' || lower(substr(replace(gen_random_uuid()::text,'-',''),1,6));

  insert into public.profiles(id, handle, display_name)
  values (
    new.id,
    candidate,
    coalesce(nullif(trim(new.raw_user_meta_data->>'display_name'),''), split_part(new.email,'@',1), 'FreeMusic user')
  );
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_freemusic on auth.users;
create trigger on_auth_user_created_freemusic
after insert on auth.users
for each row execute procedure public.handle_new_user();

alter table public.profiles enable row level security;
alter table public.friendships enable row level security;
alter table public.favorites enable row level security;

-- Profiles contain public-facing fields only. Music privacy is enforced on favorites.
drop policy if exists "Profiles are discoverable" on public.profiles;
create policy "Profiles are discoverable" on public.profiles
for select to authenticated using (true);

drop policy if exists "Users update own profile" on public.profiles;
create policy "Users update own profile" on public.profiles
for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);

drop policy if exists "Users insert own profile" on public.profiles;
create policy "Users insert own profile" on public.profiles
for insert to authenticated with check (auth.uid() = id);

-- Only participants can read a friendship row. A request can only be created by its sender.
drop policy if exists "Participants read friendships" on public.friendships;
create policy "Participants read friendships" on public.friendships
for select to authenticated
using (auth.uid() = requester_id or auth.uid() = addressee_id);

drop policy if exists "Users send friend requests" on public.friendships;
create policy "Users send friend requests" on public.friendships
for insert to authenticated
with check (auth.uid() = requester_id and status = 'pending');

-- Recipient accepts; either participant can remove the relationship.
drop policy if exists "Recipient accepts request" on public.friendships;
create policy "Recipient accepts request" on public.friendships
for update to authenticated
using (auth.uid() = addressee_id and status = 'pending')
with check (auth.uid() = addressee_id and status = 'accepted');

drop policy if exists "Participants remove friendship" on public.friendships;
create policy "Participants remove friendship" on public.friendships
for delete to authenticated
using (auth.uid() = requester_id or auth.uid() = addressee_id);

-- Users always see and manage their own favorites.
drop policy if exists "Read own or permitted favorites" on public.favorites;
create policy "Read own or permitted favorites" on public.favorites
for select to authenticated
using (
  auth.uid() = user_id
  or exists (
    select 1 from public.profiles p
    where p.id = favorites.user_id
      and (
        p.music_visibility = 'public'
        or (p.music_visibility = 'friends' and public.are_friends(auth.uid(), p.id))
      )
  )
);

drop policy if exists "Insert own favorites" on public.favorites;
create policy "Insert own favorites" on public.favorites
for insert to authenticated
with check (auth.uid() = user_id);

drop policy if exists "Delete own favorites" on public.favorites;
create policy "Delete own favorites" on public.favorites
for delete to authenticated
using (auth.uid() = user_id);


-- Prevent changing friendship participants after a request is created.
create or replace function public.guard_friendship_update()
returns trigger language plpgsql as $$
begin
  if new.requester_id <> old.requester_id or new.addressee_id <> old.addressee_id then
    raise exception 'Friendship participants cannot be changed';
  end if;
  if old.status <> 'pending' or new.status <> 'accepted' then
    raise exception 'Only a pending request can be accepted';
  end if;
  return new;
end;
$$;

drop trigger if exists guard_friendship_update_trigger on public.friendships;
create trigger guard_friendship_update_trigger
before update on public.friendships
for each row execute function public.guard_friendship_update();

-- Data API grants (RLS remains the access control layer).
grant usage on schema public to authenticated;
grant select, insert, update on public.profiles to authenticated;
grant select, insert, update, delete on public.friendships to authenticated;
grant select, insert, delete on public.favorites to authenticated;
