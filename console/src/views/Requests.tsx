import { useEffect, useRef, useState } from 'react'
import { CheckIcon, InboxIcon, LinkIcon, QuoteIcon } from 'lucide-react'
import { ApiError, api } from '@/api'
import type { Rule, State, Write } from '@/types'
import type { Group } from '@/lib/groups'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Avatar, AvatarFallback } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { initials, plural } from '@/lib/format'
import { AgentRequestCard, useAgentRequests } from '@/views/AgentRequests'

interface Props {
  state: State
  groups: Group[]
  refresh: () => void
  focus: string | null
  onFocused: () => void
}

export function Requests({ state, groups, refresh, focus, onFocused }: Props) {
  const agent = useAgentRequests()
  // Why the last change card left without being saved; its card is gone once the state refreshes.
  const [gone, setGone] = useState<string | null>(null)
  const [shown, setShown] = useState<string | null>(null)
  const onGone = (text: string) => { setGone(text); refresh() }
  const answered = (next: () => void) => () => { setGone(null); next() }
  // Your own agent's requests come first, then its changes, then other people's, each oldest first.
  const cards = [
    ...agent.pending.map((r) => ({ key: r.id, card: <AgentRequestCard key={r.id} request={r} refresh={answered(agent.refresh)} /> })),
    ...(state.writes ?? []).filter((w) => w.status === 'pending').reverse()
      .map((w) => ({ key: w.id, card: <WriteCard key={w.id} write={w} refresh={answered(refresh)} onGone={onGone} /> })),
    ...[...groups].reverse().map((g) => ({ key: g.key, card: <RequestCard key={g.key} group={g} state={state} refresh={answered(refresh)} onGone={onGone} /> })),
  ]
  // The card on screen stays until it is answered or gone, so one that arrives never takes its place under a finger.
  // One picked from the bell, or named by the link the member followed, is shown once in its place.
  const opened = useRef<string | null>(null)
  const picked = cards.find((c) => c.key === focus) ?? (agent.linked !== opened.current ? cards.find((c) => c.key === agent.linked) : undefined)
  const current = picked ?? cards.find((c) => c.key === shown) ?? cards[0]
  useEffect(() => {
    if (!agent.loaded) return
    setShown(current?.key ?? null)
    if (picked && picked.key === agent.linked) opened.current = agent.linked
    if (picked && picked.key === focus) onFocused()
  }, [agent.loaded, current?.key, picked?.key])

  // Until your own agent's requests are known, another card could take their place.
  if (!agent.loaded) return <p className="mx-auto max-w-2xl px-4 py-10 text-sm text-muted-foreground">Loading...</p>

  const others = cards.length - 1
  if (!current) {
    return (
      <main className="mx-auto flex w-full max-w-2xl flex-col gap-4 px-4 py-8">
        {agent.codeNotice ? (
          <Alert variant={agent.codeNotice.error ? 'destructive' : 'default'}>
            {agent.codeNotice.error ? null : <CheckIcon />}
            <AlertDescription>{agent.codeNotice.text}</AlertDescription>
          </Alert>
        ) : null}
        {gone ? (
          <Alert variant="destructive">
            <AlertDescription>{gone}</AlertDescription>
          </Alert>
        ) : null}
        <Card>
          <CardContent className="flex flex-col items-center gap-3 py-12 text-center">
            <div className="flex size-12 items-center justify-center rounded-full bg-muted">
              <InboxIcon className="size-5 text-muted-foreground" />
            </div>
            <div className="text-base font-semibold">Nothing waiting</div>
            <p className="max-w-sm text-sm text-muted-foreground">
              When someone's agent asks for something you keep behind "Ask me", it appears here and in the bell at the top right.
            </p>
          </CardContent>
        </Card>
      </main>
    )
  }

  return (
    <>
      {gone || others > 0 ? (
        <div className="mx-auto flex w-full max-w-2xl flex-col gap-3 px-4 pt-4">
          {gone ? (
            <Alert variant="destructive">
              <AlertDescription>{gone}</AlertDescription>
            </Alert>
          ) : null}
          {others > 0 ? <p className="text-sm text-muted-foreground">{plural(others, 'more request')} waiting after this one.</p> : null}
        </div>
      ) : null}
      {current.card}
    </>
  )
}

function RequestCard({ group, state, refresh, onGone }: { group: Group; state: State; refresh: () => void; onGone: (text: string) => void }) {
  const [on, setOn] = useState<Record<string, boolean>>(() => Object.fromEntries(group.asks.map((a) => [a.id, true])))
  const [remember, setRemember] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Only what was asked when the card opened is answered by it; asks that join later wait for the next one.
  const asks = group.asks.filter((a) => a.id in on)
  const later = group.asks.length - asks.length
  if (!asks.length && later) {
    setOn(Object.fromEntries(group.asks.map((a) => [a.id, true])))
    setRemember(false)
    setBusy(false)
  }
  const reasons = [...new Set(asks.map((a) => a.reason))]
  const count = asks.filter((a) => on[a.id]).length
  const everyone = state.items.filter((i) => i.rule === 'everyone')
  const onlyMe = state.items.filter((i) => i.rule === 'only_me')

  async function decide(share: boolean) {
    setBusy(true)
    setError(null)
    const conflicts: string[] = []
    try {
      for (const a of asks) {
        await api.decideAsk(a.id, share && on[a.id] ? 'approve' : 'deny', remember).catch((e) => {
          if (!(e instanceof ApiError && e.status === 409)) throw e
          conflicts.push(e.description ?? e.message)
        })
      }
      // Busy until the refreshed state takes the answered asks away, so nothing is sent twice.
      if (conflicts.length) onGone(conflicts.join(' '))
      else refresh()
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }

  return (
    <>
      <main className="mx-auto flex w-full max-w-2xl flex-col gap-4 px-4 py-6 pb-28">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-3">
              <Avatar size="lg">
                <AvatarFallback>{initials(group.label)}</AvatarFallback>
              </Avatar>
              <div className="min-w-0">
                <CardTitle className="text-lg">{group.label}'s agent wants to know you</CardTitle>
                <CardDescription className="truncate font-mono text-xs">{group.agent}</CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <div className="flex gap-3 rounded-lg bg-muted p-3">
              <QuoteIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
              <div className="min-w-0">
                <div className="text-xs font-medium text-muted-foreground">Why {group.label} is asking</div>
                <p className="mt-1 text-sm leading-relaxed break-words">{reasons.length > 1 ? 'They gave a reason for each item, shown with it below.' : reasons[0]}</p>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Asking for</CardTitle>
            <CardDescription>Switch off anything you do not want to share.</CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            <ul className="divide-y">
              {asks.map((a) => {
                const item = state.items.find((i) => i.id === a.item_id)
                const label = item?.label ?? a.item_id
                return (
                  <li key={a.id} className="flex items-center gap-3 px-4 py-3">
                    <LinkIcon className="size-4 shrink-0 text-muted-foreground" />
                    <div className="min-w-0 flex-1">
                      <Label htmlFor={a.id} className="text-sm font-medium">{label}</Label>
                      <div className="truncate text-xs text-muted-foreground">{item?.url}</div>
                      {reasons.length > 1 ? <p className="mt-1 text-sm leading-relaxed break-words">{a.reason}</p> : null}
                    </div>
                    <Switch id={a.id} checked={!!on[a.id]} onCheckedChange={(v) => setOn({ ...on, [a.id]: v })} aria-label={`Share ${label}`} />
                  </li>
                )
              })}
            </ul>
          </CardContent>
        </Card>

        <div className="flex flex-col gap-3 text-sm text-muted-foreground">
          {everyone.length > 0 ? (
            <div className="flex flex-wrap items-center gap-1.5">
              <span>Already shared with everyone:</span>
              {everyone.map((i) => (
                <Badge key={i.id} variant="secondary">{i.label}</Badge>
              ))}
            </div>
          ) : null}
          {onlyMe.length > 0 ? <div>{plural(onlyMe.length, 'item')} marked Only me never leave.</div> : null}
          <div className="flex items-center gap-2">
            <Checkbox id="remember" checked={remember} onCheckedChange={(v) => setRemember(v === true)} />
            <Label htmlFor="remember" className="font-normal text-foreground">Remember my answer for {group.label}</Label>
          </div>
        </div>

        {later > 0 ? <p className="text-sm text-muted-foreground">{group.label} has since asked for {plural(later, 'more item')}. You can answer that next.</p> : null}

        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
      </main>

      <div className="fixed inset-x-0 bottom-0 z-10 border-t bg-background/95 backdrop-blur">
        <div className="mx-auto flex w-full max-w-2xl gap-3 px-4 py-3">
          <Button variant="outline" size="lg" className="flex-1" disabled={busy} onClick={() => decide(false)}>Deny</Button>
          <Button size="lg" className="flex-[2]" disabled={busy || count === 0} onClick={() => decide(true)}>
            <CheckIcon className="size-4" />
            {count === 0 ? 'Share nothing' : `Share ${count} of ${asks.length}`}
          </Button>
        </div>
      </div>
    </>
  )
}

const RULE_TEXT: Record<Rule, string> = { everyone: 'Everyone', ask: 'Ask me', only_me: 'Only me' }

// Your own agent's change to what you share: exactly what it would save, before and after.
function WriteCard({ write, refresh, onGone }: { write: Write; refresh: () => void; onGone: (text: string) => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { before, after } = write

  async function decide(decision: 'approve' | 'deny') {
    setBusy(true)
    setError(null)
    try {
      await api.decideWrite(write.id, decision)
      refresh()
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) return onGone(e.description ?? e.message)
      setError((e as Error).message)
      setBusy(false)
    }
  }

  const row = (name: string, was: string | undefined, now: string) => (
    <li className="flex flex-col gap-0.5 px-4 py-3">
      <div className="text-xs font-medium text-muted-foreground">{name}</div>
      {was !== undefined && was !== now ? <div className="break-all text-sm text-muted-foreground line-through">{was}</div> : null}
      <div className="break-all text-sm">{now}</div>
    </li>
  )

  return (
    <>
      <main className="mx-auto flex w-full max-w-2xl flex-col gap-4 px-4 py-6 pb-28">
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">{before ? `Your agent wants to change ${after.label}` : `Your agent wants to add ${after.label}`}</CardTitle>
            <CardDescription className="truncate font-mono text-xs">{write.agent}</CardDescription>
          </CardHeader>
          {write.reason ? (
            <CardContent>
              <div className="flex gap-3 rounded-lg bg-muted p-3">
                <QuoteIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                <p className="min-w-0 text-sm leading-relaxed">{write.reason}</p>
              </div>
            </CardContent>
          ) : null}
        </Card>
        <Card>
          <CardContent className="p-0">
            <ul className="divide-y">
              {row('Label', undefined, after.label)}
              {row('Link', before?.value, after.value)}
              {row('Who sees it', before ? RULE_TEXT[before.rule] : undefined, RULE_TEXT[after.rule])}
            </ul>
          </CardContent>
        </Card>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
      </main>
      <div className="fixed inset-x-0 bottom-0 z-10 border-t bg-background/95 backdrop-blur">
        <div className="mx-auto flex w-full max-w-2xl gap-3 px-4 py-3">
          <Button variant="outline" size="lg" className="flex-1" disabled={busy} onClick={() => decide('deny')}>Decline</Button>
          <Button size="lg" className="flex-[2]" disabled={busy} onClick={() => decide('approve')}>
            <CheckIcon className="size-4" />
            Save it
          </Button>
        </div>
      </div>
    </>
  )
}
