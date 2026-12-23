import React, { useState, useEffect, useCallback, useMemo } from 'react'
import {
  Box,
  Heading,
  VStack,
  HStack,
  FormControl,
  FormLabel,
  FormHelperText,
  Input,
  Switch,
  Checkbox,
  Button,
  Icon,
  Text,
  Alert,
  AlertIcon,
  Badge,
  SimpleGrid,
  Divider,
  useToast,
  IconButton,
  Code,
  Flex,
  Select,
  Wrap,
  WrapItem,
} from '@chakra-ui/react'
import {
  FiShield,
  FiPlus,
  FiTrash2,
  FiKey,
  FiExternalLink,
  FiCopy,
  FiRefreshCw,
  FiSmartphone,
  FiUser,
  FiLock,
  FiUserCheck,
  FiSave,
  FiCheckCircle,
  FiClock,
  FiUnlock,
  FiSearch,
} from 'react-icons/fi'
import { buildApiPath } from '../contexts/ConfigContext'

export const DEFAULT_AUTH_SESSION_TIMEOUT = 86400 // 24 小时
export const MIN_AUTH_SESSION_TIMEOUT = 60 // 1 分钟
export const MAX_AUTH_SESSION_TIMEOUT = 365 * 86400 // 365 天

type DurationUnit = 'seconds' | 'minutes' | 'hours' | 'days'

const DURATION_UNIT_SECONDS: Record<DurationUnit, number> = {
  seconds: 1,
  minutes: 60,
  hours: 3600,
  days: 86400,
}

const SESSION_TIMEOUT_PRESETS: Array<{ label: string; seconds: number }> = [
  { label: '1 小时', seconds: 3600 },
  { label: '6 小时', seconds: 21600 },
  { label: '12 小时', seconds: 43200 },
  { label: '24 小时（推荐）', seconds: 86400 },
  { label: '7 天', seconds: 604800 },
  { label: '30 天', seconds: 2592000 },
]

const decomposeDuration = (
  seconds: number
): { amount: number; unit: DurationUnit } => {
  const safeSeconds =
    Number.isFinite(seconds) && seconds > 0
      ? Math.round(seconds)
      : DEFAULT_AUTH_SESSION_TIMEOUT
  if (safeSeconds >= 86400 && safeSeconds % 86400 === 0) {
    return { amount: safeSeconds / 86400, unit: 'days' }
  }
  if (safeSeconds >= 3600 && safeSeconds % 3600 === 0) {
    return { amount: safeSeconds / 3600, unit: 'hours' }
  }
  if (safeSeconds >= 60 && safeSeconds % 60 === 0) {
    return { amount: safeSeconds / 60, unit: 'minutes' }
  }
  return { amount: safeSeconds, unit: 'seconds' }
}

const formatSessionDuration = (seconds: number): string => {
  const safeSeconds =
    Number.isFinite(seconds) && seconds > 0
      ? Math.round(seconds)
      : DEFAULT_AUTH_SESSION_TIMEOUT
  const days = Math.floor(safeSeconds / 86400)
  const hours = Math.floor((safeSeconds % 86400) / 3600)
  const minutes = Math.floor((safeSeconds % 3600) / 60)
  const secs = safeSeconds % 60
  const parts: string[] = []
  if (days > 0) parts.push(`${days} 天`)
  if (hours > 0) parts.push(`${hours} 小时`)
  if (minutes > 0) parts.push(`${minutes} 分钟`)
  if (secs > 0 || parts.length === 0) parts.push(`${secs} 秒`)
  return parts.join(' ')
}

export interface SiteAuthUser {
  username: string
  password: string
}

export type SiteAuthScope = 'protect_all' | 'protect_paths'

export interface SiteAccessControlValue {
  auth_enabled: boolean
  auth_require_username: boolean
  auth_password_enabled: boolean
  auth_webauthn_enabled: boolean
  auth_users: SiteAuthUser[]
  auth_session_timeout: number
  auth_session_sliding: boolean
  auth_cookie_domain: string
  auth_scope: SiteAuthScope
  auth_public_paths: string[]
  auth_protected_paths: string[]
}

const PUBLIC_PATH_PRESETS: Array<{ rule: string; label: string; hint: string }> = [
  { rule: '/mcp', label: '/mcp', hint: 'MCP 接口' },
  { rule: '=/health', label: '=/health', hint: '健康检查' },
  { rule: '/api/public', label: '/api/public', hint: '公开 API' },
  { rule: '/webhook', label: '/webhook', hint: 'Webhook 回调' },
  { rule: '/.well-known', label: '/.well-known', hint: '验证文件' },
  { rule: '=/favicon.ico', label: '=/favicon.ico', hint: '网站图标' },
]

const PROTECTED_PATH_PRESETS: Array<{ rule: string; label: string; hint: string }> = [
  { rule: '/admin', label: '/admin', hint: '管理后台' },
  { rule: '/dashboard', label: '/dashboard', hint: '控制台' },
  { rule: '/manage', label: '/manage', hint: '管理端' },
  { rule: '/api/admin', label: '/api/admin', hint: '管理 API' },
  { rule: '/metrics', label: '/metrics', hint: '监控指标' },
  { rule: '=/debug', label: '=/debug', hint: '调试接口' },
]

const RESERVED_AUTH_PREFIX = '/__sslcat_auth'

const cleanUriPath = (input: string): string => {
  let cleaned = input.replace(/\/+/g, '/')
  if (!cleaned.startsWith('/')) cleaned = '/' + cleaned
  if (cleaned.length > 1 && cleaned.endsWith('/')) {
    cleaned = cleaned.replace(/\/+$/, '') || '/'
  }
  return cleaned
}

const normalizeAuthPathRule = (
  raw: string,
  scope: SiteAuthScope = 'protect_all'
): { normalized: string | null; error: string | null } => {
  const s = raw.trim()
  if (!s) return { normalized: null, error: null }
  if (s.length > 512) {
    return { normalized: null, error: '单条路径不能超过 512 个字符' }
  }
  const exact = s.startsWith('=')
  let p = exact ? s.slice(1).trim() : s
  if (!p.startsWith('/')) {
    return {
      normalized: null,
      error: `路径必须以 / 开头（精确匹配请使用 =/path）: ${s}`,
    }
  }
  if (/[\s?#\\]/.test(p) || /[\x00-\x1f\x7f]/.test(p)) {
    return {
      normalized: null,
      error: `路径不能包含空格、查询参数(?)、锚点(#)、反斜杠或控制字符: ${s}`,
    }
  }
  const lower = p.toLowerCase()
  if (
    lower.includes('..') ||
    lower.includes('%2e') ||
    lower.includes('%2f') ||
    lower.includes('%5c') ||
    lower.includes('%00')
  ) {
    return {
      normalized: null,
      error: `路径不能包含路径穿越(..)或编码分隔符: ${s}`,
    }
  }
  const cleaned = cleanUriPath(p)
  if (
    cleaned === RESERVED_AUTH_PREFIX ||
    cleaned.startsWith(RESERVED_AUTH_PREFIX + '/')
  ) {
    return {
      normalized: null,
      error: `不允许将内置认证路径 ${RESERVED_AUTH_PREFIX} 加入路径规则`,
    }
  }
  if (!exact && cleaned === '/') {
    return {
      normalized: null,
      error:
        scope === 'protect_paths'
          ? '保护整个站点请直接选择「全站保护」模式；如仅保护首页请使用 =/'
          : '不允许将 / 设为公开前缀（会导致整站免认证）；若仅放行首页请使用 =/，或直接关闭访问控制',
    }
  }
  return { normalized: exact ? `=${cleaned}` : cleaned, error: null }
}

const evaluatePathRuleTest = (
  rawInput: string,
  scope: SiteAuthScope,
  rules: string[]
): {
  status: 'empty' | 'public' | 'protected' | 'unsafe'
  matchedRule?: string
  reason: string
} => {
  const raw = rawInput.trim()
  if (!raw) return { status: 'empty', reason: '' }
  const pathOnly = raw.split('?')[0].split('#')[0]
  if (!pathOnly.startsWith('/')) {
    return { status: 'protected', reason: '请输入以 / 开头的请求路径' }
  }
  const lower = pathOnly.toLowerCase()
  const hasDotDotSeg = pathOnly.split('/').includes('..')
  if (
    hasDotDotSeg ||
    pathOnly.includes('\\') ||
    pathOnly.includes('\0') ||
    lower.includes('%2e') ||
    lower.includes('%2f') ||
    lower.includes('%5c') ||
    lower.includes('%00')
  ) {
    return {
      status: 'unsafe',
      reason: '检测到路径穿越或编码分隔符，安全策略一律强制要求登录（Fail-Closed）',
    }
  }
  const cleaned = cleanUriPath(pathOnly)
  if (
    cleaned === RESERVED_AUTH_PREFIX ||
    cleaned.startsWith(RESERVED_AUTH_PREFIX + '/')
  ) {
    return {
      status: 'protected',
      reason: '内置认证路径不参与路径白名单匹配',
    }
  }

  let matchedRule: string | undefined
  let matchedMode: 'exact' | 'prefix' | undefined
  for (const r of rules) {
    const { normalized } = normalizeAuthPathRule(r, scope)
    if (!normalized) continue
    if (normalized.startsWith('=')) {
      if (cleaned === normalized.slice(1)) {
        matchedRule = normalized
        matchedMode = 'exact'
        break
      }
    } else if (cleaned === normalized || cleaned.startsWith(normalized + '/')) {
      matchedRule = normalized
      matchedMode = 'prefix'
      break
    }
  }

  if (scope === 'protect_paths') {
    if (rules.length === 0) {
      return {
        status: 'protected',
        reason: '尚未配置受保护路径，默认按安全兜底要求登录',
      }
    }
    if (matchedRule) {
      return {
        status: 'protected',
        matchedRule,
        reason: `${matchedMode === 'exact' ? '精确' : '按路径段前缀'}命中受保护规则 ${matchedRule}，访客必须通过 SSLcat 登录认证`,
      }
    }
    return {
      status: 'public',
      reason: '未命中受保护路径，按「默认公开」策略直接放行',
    }
  }

  if (matchedRule) {
    return {
      status: 'public',
      matchedRule,
      reason: `${matchedMode === 'exact' ? '精确' : '按路径段前缀'}命中公开规则 ${matchedRule}，将跳过 SSLcat 登录页直接放行`,
    }
  }
  return {
    status: 'protected',
    reason: '未命中公开例外路径，按「全站保护」策略需通过 SSLcat 认证',
  }
}

const describeAuthPathRule = (rule: string): string => {
  if (rule.startsWith('=')) {
    const exactPath = rule.slice(1)
    return `仅精确匹配 ${exactPath}（不含子路径）`
  }
  return `匹配 ${rule} 及 ${rule}/*（不匹配 ${rule}-xxx）`
}

type SiteAuthMode =
  | 'username_password'
  | 'password_only'
  | 'username_webauthn'
  | 'webauthn_only'

interface SiteWebAuthnCredential {
  id: string
  domain: string
  username: string
  credential_id: string
  device_name: string
  created_at: string
  last_used_at?: string
}

interface SiteAccessControlProps {
  domain: string
  value: SiteAccessControlValue
  onChange: (next: SiteAccessControlValue) => void
  adminPrefix: string
  title?: string
  siteType?: 'proxy' | 'static' | 'php'
  isExistingSite?: boolean
  savedValue?: SiteAccessControlValue | null
  onSaved?: (saved: SiteAccessControlValue) => void
}

export const defaultSiteAccessControl = (): SiteAccessControlValue => ({
  auth_enabled: false,
  auth_require_username: true,
  auth_password_enabled: true,
  auth_webauthn_enabled: false,
  auth_users: [{ username: '', password: '' }],
  auth_session_timeout: DEFAULT_AUTH_SESSION_TIMEOUT,
  auth_session_sliding: true,
  auth_cookie_domain: '',
  auth_scope: 'protect_all',
  auth_public_paths: [],
  auth_protected_paths: [],
})

export const parseSiteAccessControlFromApi = (item: any): SiteAccessControlValue => {
  const authUsers: SiteAuthUser[] =
    Array.isArray(item?.auth_users) && item.auth_users.length > 0
      ? item.auth_users.map((u: any) => ({
          username: u?.username ?? '',
          password: u?.password ?? '',
        }))
      : [{ username: '', password: '' }]

  const authScope: SiteAuthScope =
    item?.auth_scope === 'protect_paths' ? 'protect_paths' : 'protect_all'

  const authPublicPaths: string[] = Array.isArray(item?.auth_public_paths)
    ? item.auth_public_paths.filter((p: any) => typeof p === 'string' && p.trim() !== '')
    : []

  const authProtectedPaths: string[] = Array.isArray(item?.auth_protected_paths)
    ? item.auth_protected_paths.filter((p: any) => typeof p === 'string' && p.trim() !== '')
    : []

  return {
    auth_enabled: item?.auth_enabled ?? false,
    auth_require_username: item?.auth_require_username ?? true,
    auth_password_enabled: item?.auth_password_enabled ?? true,
    auth_webauthn_enabled: item?.auth_webauthn_enabled ?? false,
    auth_users: authUsers,
    auth_session_timeout: item?.auth_session_timeout || DEFAULT_AUTH_SESSION_TIMEOUT,
    auth_session_sliding: item?.auth_session_sliding ?? true,
    auth_cookie_domain: item?.auth_cookie_domain || '',
    auth_scope: authScope,
    auth_public_paths: authPublicPaths,
    auth_protected_paths: authProtectedPaths,
  }
}

export const buildSiteAccessControlPayload = (
  value: SiteAccessControlValue,
  fallbackDomain: string
) => {
  const filteredUsers = value.auth_password_enabled
    ? value.auth_users
        .map((u) => ({
          username: value.auth_require_username ? u.username.trim() : '',
          password: u.password.trim(),
        }))
        .filter((u) => (value.auth_require_username ? u.username && u.password : Boolean(u.password)))
    : []

  const scope: SiteAuthScope =
    value.auth_scope === 'protect_paths' ? 'protect_paths' : 'protect_all'

  const dedupPaths = (list: string[], s: SiteAuthScope): string[] => {
    const seen = new Set<string>()
    const out: string[] = []
    for (const raw of list || []) {
      const { normalized } = normalizeAuthPathRule(raw, s)
      if (normalized && !seen.has(normalized)) {
        seen.add(normalized)
        out.push(normalized)
      }
    }
    return out
  }

  return {
    auth_enabled: value.auth_enabled,
    auth_require_username: value.auth_require_username,
    auth_password_enabled: value.auth_password_enabled,
    auth_webauthn_enabled: value.auth_webauthn_enabled,
    auth_users: filteredUsers,
    auth_session_timeout: value.auth_session_timeout || DEFAULT_AUTH_SESSION_TIMEOUT,
    auth_session_sliding: value.auth_session_sliding,
    auth_cookie_domain: value.auth_cookie_domain.trim() || fallbackDomain.trim(),
    auth_scope: scope,
    auth_public_paths: scope === 'protect_all' ? dedupPaths(value.auth_public_paths, 'protect_all') : [],
    auth_protected_paths:
      scope === 'protect_paths' ? dedupPaths(value.auth_protected_paths, 'protect_paths') : [],
  }
}

export const validateSiteAccessControl = (value: SiteAccessControlValue): string | null => {
  if (!value.auth_enabled) return null
  if (!value.auth_password_enabled && !value.auth_webauthn_enabled) {
    return '请至少启用密码登录或指纹 / Passkey 登录中的一种'
  }
  if (value.auth_password_enabled) {
    const validCount = value.auth_users.filter((u) =>
      value.auth_require_username
        ? u.username.trim() && u.password.trim()
        : u.password.trim()
    ).length
    if (validCount === 0) {
      return value.auth_require_username
        ? '请至少填写一个有效的用户名和密码'
        : '请至少填写一个访问密码'
    }
  }
  if (
    !Number.isFinite(value.auth_session_timeout) ||
    value.auth_session_timeout < MIN_AUTH_SESSION_TIMEOUT
  ) {
    return `登录有效期不能少于 ${MIN_AUTH_SESSION_TIMEOUT} 秒（1 分钟）`
  }
  if (value.auth_session_timeout > MAX_AUTH_SESSION_TIMEOUT) {
    return '登录有效期不能超过 365 天'
  }
  const scope: SiteAuthScope =
    value.auth_scope === 'protect_paths' ? 'protect_paths' : 'protect_all'
  const activeList =
    scope === 'protect_paths'
      ? value.auth_protected_paths || []
      : value.auth_public_paths || []
  if (scope === 'protect_paths' && activeList.length === 0) {
    return '已选择「仅保护指定路径」模式，请至少添加一条需要保护的路径'
  }
  for (const raw of activeList) {
    const { error } = normalizeAuthPathRule(raw, scope)
    if (error) {
      return error
    }
  }
  return null
}

const deriveAuthMode = (value: SiteAccessControlValue): SiteAuthMode => {
  if (value.auth_webauthn_enabled) {
    return value.auth_require_username ? 'username_webauthn' : 'webauthn_only'
  }
  return value.auth_require_username ? 'username_password' : 'password_only'
}

const isSameAccessControl = (
  a: SiteAccessControlValue,
  b: SiteAccessControlValue,
  fallbackDomain: string
): boolean => {
  const pa = buildSiteAccessControlPayload(a, fallbackDomain)
  const pb = buildSiteAccessControlPayload(b, fallbackDomain)
  return JSON.stringify(pa) === JSON.stringify(pb)
}

const AUTH_MODE_OPTIONS: Array<{
  id: SiteAuthMode
  title: string
  description: string
  badge: string
  icon: React.ElementType
}> = [
  {
    id: 'username_password',
    title: '用户名 + 密码',
    description: '传统账号密码认证，访客需输入用户名和密码',
    badge: '密码',
    icon: FiUser,
  },
  {
    id: 'password_only',
    title: '仅密码（免用户名）',
    description: '无需输入用户名，填写访问密码即可放行',
    badge: '密码',
    icon: FiLock,
  },
  {
    id: 'username_webauthn',
    title: '用户名 + 指纹 / Passkey',
    description: '输入用户名后使用已绑定的指纹、面容或安全密钥登录',
    badge: '指纹',
    icon: FiUserCheck,
  },
  {
    id: 'webauthn_only',
    title: '仅指纹 / Passkey（免用户名）',
    description: '无需输入用户名，点击按钮即可本机指纹 / 面容一键登录',
    badge: '指纹',
    icon: FiSmartphone,
  },
]

const SiteAccessControl: React.FC<SiteAccessControlProps> = ({
  domain,
  value,
  onChange,
  adminPrefix,
  title = '访问控制',
  siteType,
  isExistingSite = false,
  savedValue,
  onSaved,
}) => {
  const toast = useToast()
  const [credentials, setCredentials] = useState<SiteWebAuthnCredential[]>([])
  const [loadingCreds, setLoadingCreds] = useState(false)
  const [savingConfig, setSavingConfig] = useState(false)
  const [enrollUsername, setEnrollUsername] = useState('')
  const [enrollDeviceName, setEnrollDeviceName] = useState('')
  const [generatingToken, setGeneratingToken] = useState(false)
  const [enrollLink, setEnrollLink] = useState<{
    url: string
    expires_at: string
    username: string
  } | null>(null)
  const [publicPathInput, setPublicPathInput] = useState('')
  const [publicPathMode, setPublicPathMode] = useState<'prefix' | 'exact'>('prefix')
  const [publicPathError, setPublicPathError] = useState<string | null>(null)
  const [testPathInput, setTestPathInput] = useState('')

  const initialDuration = decomposeDuration(value.auth_session_timeout)
  const [durationUnit, setDurationUnit] = useState<DurationUnit>(initialDuration.unit)
  const [durationText, setDurationText] = useState<string>(String(initialDuration.amount))

  useEffect(() => {
    const currentFromInputs = Math.round(
      Number(durationText) * DURATION_UNIT_SECONDS[durationUnit]
    )
    if (currentFromInputs !== value.auth_session_timeout) {
      const next = decomposeDuration(value.auth_session_timeout)
      setDurationUnit(next.unit)
      setDurationText(String(next.amount))
    }
  }, [value.auth_session_timeout])

  const trimmedDomain = domain.trim()
  const activeMode = deriveAuthMode(value)

  const hasUnsavedChanges = useMemo(() => {
    if (!isExistingSite || !savedValue) return false
    return !isSameAccessControl(value, savedValue, trimmedDomain)
  }, [isExistingSite, savedValue, value, trimmedDomain])

  const loadCredentials = useCallback(async () => {
    if (!trimmedDomain || !value.auth_enabled || !value.auth_webauthn_enabled) {
      return
    }
    setLoadingCreds(true)
    try {
      const resp = await fetch(
        buildApiPath(
          adminPrefix,
          `/site-auth/webauthn/credentials?domain=${encodeURIComponent(trimmedDomain)}`
        ),
        { credentials: 'include' }
      )
      if (resp.ok) {
        const data = await resp.json()
        setCredentials(Array.isArray(data.credentials) ? data.credentials : [])
      }
    } catch (err) {
      console.error('Failed to load site webauthn credentials:', err)
    } finally {
      setLoadingCreds(false)
    }
  }, [adminPrefix, trimmedDomain, value.auth_enabled, value.auth_webauthn_enabled])

  useEffect(() => {
    loadCredentials()
  }, [loadCredentials])

  // 当用户在新标签页完成绑定切回管理面板时自动刷新设备列表
  useEffect(() => {
    if (!value.auth_enabled || !value.auth_webauthn_enabled || !trimmedDomain) return
    const handleFocus = () => {
      loadCredentials()
    }
    window.addEventListener('focus', handleFocus)
    return () => window.removeEventListener('focus', handleFocus)
  }, [value.auth_enabled, value.auth_webauthn_enabled, trimmedDomain, loadCredentials])

  const updateField = <K extends keyof SiteAccessControlValue>(
    field: K,
    nextVal: SiteAccessControlValue[K]
  ) => {
    onChange({ ...value, [field]: nextVal })
  }

  const handleSelectTimeoutPreset = (seconds: number) => {
    const next = decomposeDuration(seconds)
    setDurationUnit(next.unit)
    setDurationText(String(next.amount))
    updateField('auth_session_timeout', seconds)
  }

  const handleDurationTextChange = (raw: string) => {
    setDurationText(raw)
    const parsed = Number(raw)
    if (Number.isFinite(parsed) && parsed > 0) {
      const nextSeconds = Math.round(parsed * DURATION_UNIT_SECONDS[durationUnit])
      if (nextSeconds > 0) {
        updateField('auth_session_timeout', nextSeconds)
      }
    }
  }

  const handleDurationBlur = () => {
    const parsed = Number(durationText)
    if (!Number.isFinite(parsed) || parsed <= 0) {
      const fallback = decomposeDuration(value.auth_session_timeout)
      setDurationUnit(fallback.unit)
      setDurationText(String(fallback.amount))
      return
    }
    const clamped = Math.min(
      MAX_AUTH_SESSION_TIMEOUT,
      Math.max(MIN_AUTH_SESSION_TIMEOUT, Math.round(parsed * DURATION_UNIT_SECONDS[durationUnit]))
    )
    if (clamped !== value.auth_session_timeout) {
      updateField('auth_session_timeout', clamped)
    }
  }

  const handleDurationUnitChange = (nextUnit: DurationUnit) => {
    setDurationUnit(nextUnit)
    const parsed = Number(durationText)
    if (Number.isFinite(parsed) && parsed > 0) {
      const clamped = Math.min(
        MAX_AUTH_SESSION_TIMEOUT,
        Math.max(MIN_AUTH_SESSION_TIMEOUT, Math.round(parsed * DURATION_UNIT_SECONDS[nextUnit]))
      )
      updateField('auth_session_timeout', clamped)
    }
  }

  const handleSelectMode = (mode: SiteAuthMode) => {
    switch (mode) {
      case 'username_password':
        onChange({
          ...value,
          auth_require_username: true,
          auth_password_enabled: true,
          auth_webauthn_enabled: false,
        })
        break
      case 'password_only':
        onChange({
          ...value,
          auth_require_username: false,
          auth_password_enabled: true,
          auth_webauthn_enabled: false,
        })
        break
      case 'username_webauthn':
        onChange({
          ...value,
          auth_require_username: true,
          auth_password_enabled: false,
          auth_webauthn_enabled: true,
        })
        break
      case 'webauthn_only':
        onChange({
          ...value,
          auth_require_username: false,
          auth_password_enabled: false,
          auth_webauthn_enabled: true,
        })
        break
    }
  }

  const handleUserChange = (index: number, field: keyof SiteAuthUser, val: string) => {
    const nextUsers = value.auth_users.map((u, i) =>
      i === index ? { ...u, [field]: val } : u
    )
    onChange({ ...value, auth_users: nextUsers })
  }

  const handleAddUser = () => {
    onChange({
      ...value,
      auth_users: [...value.auth_users, { username: '', password: '' }],
    })
  }

  const handleRemoveUser = (index: number) => {
    if (value.auth_users.length <= 1) return
    onChange({
      ...value,
      auth_users: value.auth_users.filter((_, i) => i !== index),
    })
  }

  const activeScope: SiteAuthScope =
    value.auth_scope === 'protect_paths' ? 'protect_paths' : 'protect_all'
  const isProtectPathsMode = activeScope === 'protect_paths'
  const activePathField: 'auth_public_paths' | 'auth_protected_paths' = isProtectPathsMode
    ? 'auth_protected_paths'
    : 'auth_public_paths'
  const activePathRules = (isProtectPathsMode
    ? value.auth_protected_paths
    : value.auth_public_paths) || []
  const activePathPresets = isProtectPathsMode ? PROTECTED_PATH_PRESETS : PUBLIC_PATH_PRESETS

  const handleSelectAuthScope = (nextScope: SiteAuthScope) => {
    setPublicPathError(null)
    updateField('auth_scope', nextScope)
  }

  const handleAddPathRule = () => {
    const raw = publicPathInput.trim()
    if (!raw) return
    const items = raw
      .split(/[\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    const next = [...activePathRules]
    let addedCount = 0

    for (let item of items) {
      let candidate = item
      if (!candidate.startsWith('=') && !candidate.startsWith('/')) {
        candidate = '/' + candidate
      }
      if (publicPathMode === 'exact' && !candidate.startsWith('=')) {
        candidate = '=' + candidate
      }
      const { normalized, error } = normalizeAuthPathRule(candidate, activeScope)
      if (error) {
        setPublicPathError(error)
        return
      }
      if (normalized && !next.includes(normalized)) {
        next.push(normalized)
        addedCount++
      }
    }

    setPublicPathError(null)
    setPublicPathInput('')
    if (addedCount > 0) {
      updateField(activePathField, next)
    } else {
      toast({
        title: '路径已在规则列表中',
        status: 'info',
        duration: 2000,
        isClosable: true,
      })
    }
  }

  const handleTogglePresetPathRule = (rule: string) => {
    setPublicPathError(null)
    if (activePathRules.includes(rule)) {
      updateField(
        activePathField,
        activePathRules.filter((p) => p !== rule)
      )
    } else {
      updateField(activePathField, [...activePathRules, rule])
    }
  }

  const handleRemovePathRule = (rule: string) => {
    updateField(
      activePathField,
      activePathRules.filter((p) => p !== rule)
    )
  }

  const handleTogglePathRuleExact = (rule: string) => {
    const isExact = rule.startsWith('=')
    const nextRule = isExact ? rule.slice(1) : `=${rule}`
    const { normalized, error } = normalizeAuthPathRule(nextRule, activeScope)
    if (error || !normalized) {
      toast({
        title: '无法切换匹配模式',
        description: error || '规则无效',
        status: 'warning',
        duration: 3000,
        isClosable: true,
      })
      return
    }
    const next = activePathRules
      .map((p) => (p === rule ? normalized : p))
      .filter((p, idx, arr) => arr.indexOf(p) === idx)
    updateField(activePathField, next)
  }

  const pathTestResult = useMemo(
    () => evaluatePathRuleTest(testPathInput, activeScope, activePathRules),
    [testPathInput, activeScope, activePathRules]
  )

  const saveAccessControlNow = async (silent = false): Promise<boolean> => {
    if (!isExistingSite || !trimmedDomain) {
      return false
    }
    const validationErr = validateSiteAccessControl(value)
    if (validationErr) {
      toast({
        title: '访问控制配置错误',
        description: validationErr,
        status: 'error',
        duration: 4000,
        isClosable: true,
      })
      return false
    }

    setSavingConfig(true)
    try {
      const resp = await fetch(buildApiPath(adminPrefix, '/site-auth/config'), {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          site_type: siteType || '',
          domain: trimmedDomain,
          ...buildSiteAccessControlPayload(value, trimmedDomain),
        }),
      })
      const data = await resp.json()
      if (!resp.ok || !data.success) {
        throw new Error(data.error || '保存访问控制配置失败')
      }
      onSaved?.({
        ...value,
        auth_users: value.auth_users.map((u) => ({ ...u })),
        auth_public_paths: [...(value.auth_public_paths || [])],
        auth_protected_paths: [...(value.auth_protected_paths || [])],
      })
      if (!silent) {
        toast({
          title: '访问控制配置已保存',
          description: '新认证方式已在目标站点立即生效',
          status: 'success',
          duration: 3000,
          isClosable: true,
        })
      }
      return true
    } catch (err) {
      toast({
        title: '保存访问控制失败',
        description: err instanceof Error ? err.message : '未知错误',
        status: 'error',
        duration: 4000,
        isClosable: true,
      })
      return false
    } finally {
      setSavingConfig(false)
    }
  }

  const handleGenerateEnrollLink = async () => {
    if (!trimmedDomain) {
      toast({
        title: '请先填写域名',
        description: '指纹 / Passkey 需要绑定到具体站点域名',
        status: 'warning',
        duration: 3000,
        isClosable: true,
      })
      return
    }
    if (value.auth_require_username && !enrollUsername.trim()) {
      toast({
        title: '请输入用户名',
        description: '当前为“用户名 + 指纹”模式，绑定指纹时需指定所属用户名',
        status: 'warning',
        duration: 3000,
        isClosable: true,
      })
      return
    }

    setGeneratingToken(true)
    let autoSaved = false
    try {
      // 对于已存在的站点，如果当前访问控制设置尚未保存，先自动同步保存，
      // 避免用户绑定完指纹点“前往站点首页”时仍看到旧的密码登录页。
      if (isExistingSite && hasUnsavedChanges) {
        const savedOk = await saveAccessControlNow(true)
        if (!savedOk) {
          return
        }
        autoSaved = true
      }

      const resp = await fetch(
        buildApiPath(adminPrefix, '/site-auth/webauthn/enroll-token'),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({
            domain: trimmedDomain,
            username: value.auth_require_username ? enrollUsername.trim() : '',
            device_name: enrollDeviceName.trim() || 'Passkey 设备',
          }),
        }
      )
      const data = await resp.json()
      if (!resp.ok || !data.success) {
        throw new Error(data.error || '生成绑定链接失败')
      }
      setEnrollLink({
        url: data.enroll_url,
        expires_at: data.expires_at,
        username: data.username || '',
      })
      toast({
        title: autoSaved ? '已保存指纹登录设置并生成绑定链接' : '已生成指纹绑定链接',
        description: '请点击“打开绑定页面”或复制链接到目标设备打开（10 分钟内有效）',
        status: 'success',
        duration: 4500,
        isClosable: true,
      })
    } catch (err) {
      toast({
        title: '生成失败',
        description: err instanceof Error ? err.message : '未知错误',
        status: 'error',
        duration: 4000,
        isClosable: true,
      })
    } finally {
      setGeneratingToken(false)
    }
  }

  const handleCopyLink = async () => {
    if (!enrollLink) return
    try {
      await navigator.clipboard.writeText(enrollLink.url)
      toast({
        title: '已复制绑定链接',
        status: 'success',
        duration: 2000,
        isClosable: true,
      })
    } catch {
      toast({
        title: '复制失败',
        description: '请手动复制下方链接',
        status: 'warning',
        duration: 2500,
        isClosable: true,
      })
    }
  }

  const handleDeleteCredential = async (credentialId: string) => {
    if (!trimmedDomain) return
    try {
      const resp = await fetch(
        buildApiPath(adminPrefix, '/site-auth/webauthn/credentials/delete'),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({
            domain: trimmedDomain,
            credential_id: credentialId,
          }),
        }
      )
      const data = await resp.json()
      if (!resp.ok || !data.success) {
        throw new Error(data.error || '删除失败')
      }
      setCredentials((prev) => prev.filter((c) => c.credential_id !== credentialId))
      toast({
        title: '已删除指纹设备',
        status: 'success',
        duration: 2500,
        isClosable: true,
      })
    } catch (err) {
      toast({
        title: '删除失败',
        description: err instanceof Error ? err.message : '未知错误',
        status: 'error',
        duration: 3500,
        isClosable: true,
      })
    }
  }

  const getModeSummary = () => {
    const parts: string[] = []
    if (value.auth_webauthn_enabled) {
      parts.push(value.auth_require_username ? '用户名 + 指纹 / Passkey' : '仅指纹 / Passkey（免用户名）')
    }
    if (value.auth_password_enabled) {
      parts.push(
        value.auth_webauthn_enabled
          ? value.auth_require_username
            ? '备用：用户名 + 密码'
            : '备用：仅密码'
          : value.auth_require_username
            ? '用户名 + 密码'
            : '仅密码（免用户名）'
      )
    }
    return parts
  }

  const modeSummary = getModeSummary()

  return (
    <Box>
      <Heading size="md" mb={4} display="flex" alignItems="center">
        <Icon as={FiShield} mr={2} />
        {title}
      </Heading>
      <VStack spacing={4} align="stretch">
        <HStack justify="space-between">
          <Box>
            <FormLabel mb={0}>启用访问控制</FormLabel>
            <Text fontSize="sm" color="gray.500">
              访问站点前需通过网页认证，可按需选择密码或指纹 / Passkey 登录方式
            </Text>
          </Box>
          <Switch
            isChecked={value.auth_enabled}
            onChange={(e) => updateField('auth_enabled', e.target.checked)}
          />
        </HStack>

        {isExistingSite && hasUnsavedChanges && (
          <Alert status="warning" borderRadius="md" py={2.5} justifyContent="space-between">
            <HStack spacing={2}>
              <AlertIcon />
              <Text fontSize="sm">
                访问控制设置已修改，尚未保存到服务器（点击右侧按钮或页面底部“保存”后生效）
              </Text>
            </HStack>
            <Button
              size="sm"
              colorScheme="blue"
              leftIcon={<Icon as={FiSave} />}
              isLoading={savingConfig}
              onClick={() => saveAccessControlNow(false)}
              flexShrink={0}
              ml={3}
            >
              立即保存访问控制
            </Button>
          </Alert>
        )}

        {value.auth_enabled && (
          <VStack spacing={4} align="stretch" pl={{ base: 0, md: 2 }}>
            {!isExistingSite && (
              <Alert status="info" borderRadius="md" py={2}>
                <AlertIcon />
                <Text fontSize="sm">
                  新建站点请先保存完整站点配置，访问控制和指纹登录才会在目标域名生效。
                </Text>
              </Alert>
            )}

            {/* 认证方式单选卡片 */}
            <Box p={4} borderWidth="1px" borderRadius="md" bg="gray.50">
              <VStack spacing={3} align="stretch">
                <Flex justify="space-between" align="center" wrap="wrap" gap={2}>
                  <Box>
                    <Text fontWeight="semibold" fontSize="sm">
                      选择认证方式（四选一）
                    </Text>
                    <Text fontSize="xs" color="gray.500">
                      每种认证方式独立成项，点击卡片直接切换
                    </Text>
                  </Box>
                  <HStack spacing={2} wrap="wrap">
                    {modeSummary.map((label) => (
                      <Badge key={label} colorScheme="blue" px={2} py={0.5} borderRadius="md">
                        {label}
                      </Badge>
                    ))}
                  </HStack>
                </Flex>

                <SimpleGrid columns={{ base: 1, md: 2 }} spacing={3} pt={1}>
                  {AUTH_MODE_OPTIONS.map((opt) => {
                    const selected = activeMode === opt.id
                    return (
                      <Box
                        key={opt.id}
                        role="radio"
                        aria-checked={selected}
                        tabIndex={0}
                        cursor="pointer"
                        p={3.5}
                        borderWidth="2px"
                        borderRadius="md"
                        borderColor={selected ? 'blue.500' : 'gray.200'}
                        bg={selected ? 'blue.50' : 'white'}
                        _hover={{
                          borderColor: selected ? 'blue.500' : 'blue.300',
                          bg: selected ? 'blue.50' : 'gray.50',
                        }}
                        transition="all 0.15s"
                        onClick={() => handleSelectMode(opt.id)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault()
                            handleSelectMode(opt.id)
                          }
                        }}
                      >
                        <Flex align="flex-start" justify="space-between" gap={3}>
                          <HStack align="flex-start" spacing={3}>
                            <Box
                              mt={0.5}
                              p={1.5}
                              borderRadius="md"
                              bg={selected ? 'blue.500' : 'gray.100'}
                              color={selected ? 'white' : 'gray.600'}
                              flexShrink={0}
                            >
                              <Icon as={opt.icon} boxSize={4} display="block" />
                            </Box>
                            <Box>
                              <HStack spacing={2} mb={0.5}>
                                <Text fontWeight="semibold" fontSize="sm" color="gray.800">
                                  {opt.title}
                                </Text>
                                <Badge
                                  size="sm"
                                  colorScheme={opt.badge === '指纹' ? 'purple' : 'gray'}
                                  fontSize="10px"
                                >
                                  {opt.badge}
                                </Badge>
                              </HStack>
                              <Text fontSize="xs" color="gray.600">
                                {opt.description}
                              </Text>
                            </Box>
                          </HStack>
                          <Box mt={0.5} flexShrink={0}>
                            {selected ? (
                              <Icon as={FiCheckCircle} color="blue.500" boxSize={5} />
                            ) : (
                              <Box
                                w={4}
                                h={4}
                                borderRadius="full"
                                borderWidth="2px"
                                borderColor="gray.300"
                              />
                            )}
                          </Box>
                        </Flex>
                      </Box>
                    )
                  })}
                </SimpleGrid>

                {/* 指纹模式下可选开启密码作为备用方式 */}
                {value.auth_webauthn_enabled && (
                  <Box
                    mt={1}
                    px={3.5}
                    py={2.5}
                    borderWidth="1px"
                    borderRadius="md"
                    bg="white"
                    borderColor="gray.200"
                  >
                    <Checkbox
                      isChecked={value.auth_password_enabled}
                      onChange={(e) => updateField('auth_password_enabled', e.target.checked)}
                      colorScheme="blue"
                    >
                      <Text fontSize="sm" fontWeight="medium">
                        同时保留密码登录作为备用方式
                      </Text>
                    </Checkbox>
                    <Text fontSize="xs" color="gray.500" pl={6} mt={0.5}>
                      默认仅使用指纹 / Passkey；勾选后登录页将同时显示
                      {value.auth_require_username ? '“用户名 + 密码”' : '“访问密码”'}
                      入口，方便不支持指纹的设备应急登录
                    </Text>
                  </Box>
                )}
              </VStack>
            </Box>

            {/* 密码配置区 */}
            {value.auth_password_enabled && (
              <VStack spacing={3} align="stretch">
                <Alert status="info" borderRadius="md" py={2}>
                  <AlertIcon />
                  <Text fontSize="sm">
                    {value.auth_require_username
                      ? '配置允许登录的用户名和密码'
                      : '当前为免用户名模式：只需配置访问密码，访客输入任一密码即可访问'}
                  </Text>
                </Alert>

                {value.auth_users.map((user, index) => (
                  <HStack key={index} spacing={3} align="flex-end">
                    {value.auth_require_username && (
                      <FormControl>
                        <FormLabel fontSize="sm">用户名</FormLabel>
                        <Input
                          value={user.username}
                          onChange={(e) => handleUserChange(index, 'username', e.target.value)}
                          placeholder="请输入用户名"
                        />
                      </FormControl>
                    )}
                    <FormControl>
                      <FormLabel fontSize="sm">
                        {value.auth_require_username ? '密码' : `访问密码 #${index + 1}`}
                      </FormLabel>
                      <Input
                        type="password"
                        value={user.password}
                        onChange={(e) => handleUserChange(index, 'password', e.target.value)}
                        placeholder={value.auth_require_username ? '请输入密码' : '请输入访问密码'}
                      />
                    </FormControl>
                    <Button
                      colorScheme="red"
                      variant="outline"
                      onClick={() => handleRemoveUser(index)}
                      isDisabled={value.auth_users.length <= 1}
                    >
                      删除
                    </Button>
                  </HStack>
                ))}

                <Button
                  leftIcon={<Icon as={FiPlus} />}
                  variant="outline"
                  size="sm"
                  alignSelf="flex-start"
                  onClick={handleAddUser}
                >
                  {value.auth_require_username ? '添加用户' : '添加密码'}
                </Button>
              </VStack>
            )}

            {/* 指纹 / Passkey 设备管理区 */}
            {value.auth_webauthn_enabled && (
              <Box p={4} borderWidth="1px" borderRadius="md">
                <VStack spacing={4} align="stretch">
                  <Flex justify="space-between" align="center">
                    <HStack>
                      <Icon as={FiKey} color="blue.500" />
                      <Text fontWeight="semibold">指纹 / Passkey 设备管理</Text>
                      <Badge colorScheme={credentials.length > 0 ? 'green' : 'gray'}>
                        已绑定 {credentials.length} 台
                      </Badge>
                    </HStack>
                    <Button
                      size="xs"
                      variant="ghost"
                      leftIcon={<Icon as={FiRefreshCw} />}
                      isLoading={loadingCreds}
                      onClick={loadCredentials}
                    >
                      刷新列表
                    </Button>
                  </Flex>

                  <Text fontSize="xs" color="gray.500">
                    由于浏览器 WebAuthn 安全规范，指纹凭证需在目标站点域名（https://{trimmedDomain || 'example.com'}）下完成绑定。
                    点击下方按钮生成一次性绑定链接并在目标设备打开即可完成指纹 / 面容注册
                    {isExistingSite ? '（生成链接时会自动保存当前访问控制设置）' : ''}。
                  </Text>

                  {/* 已绑定设备列表 */}
                  {credentials.length > 0 ? (
                    <VStack spacing={2} align="stretch">
                      {credentials.map((cred) => (
                        <Flex
                          key={cred.credential_id}
                          p={3}
                          borderWidth="1px"
                          borderRadius="md"
                          justify="space-between"
                          align="center"
                          bg="white"
                        >
                          <HStack spacing={3}>
                            <Icon as={FiSmartphone} color="blue.500" />
                            <Box>
                              <HStack spacing={2}>
                                <Text fontWeight="medium" fontSize="sm">
                                  {cred.device_name || 'Passkey 设备'}
                                </Text>
                                {cred.username ? (
                                  <Badge colorScheme="purple" fontSize="xs">
                                    用户: {cred.username}
                                  </Badge>
                                ) : (
                                  <Badge colorScheme="teal" fontSize="xs">
                                    无需用户名
                                  </Badge>
                                )}
                              </HStack>
                              <Text fontSize="xs" color="gray.500">
                                绑定于 {new Date(cred.created_at).toLocaleString()}
                                {cred.last_used_at
                                  ? ` · 最近使用 ${new Date(cred.last_used_at).toLocaleString()}`
                                  : ''}
                              </Text>
                            </Box>
                          </HStack>
                          <IconButton
                            aria-label="删除指纹设备"
                            icon={<Icon as={FiTrash2} />}
                            size="sm"
                            colorScheme="red"
                            variant="ghost"
                            onClick={() => handleDeleteCredential(cred.credential_id)}
                          />
                        </Flex>
                      ))}
                    </VStack>
                  ) : (
                    <Alert status="warning" borderRadius="md" py={2}>
                      <AlertIcon />
                      <Text fontSize="sm">
                        当前域名尚未绑定指纹设备，请先生成绑定链接并完成至少一台设备的绑定。
                      </Text>
                    </Alert>
                  )}

                  <Divider />

                  {/* 生成一次性绑定链接 */}
                  <SimpleGrid columns={{ base: 1, md: value.auth_require_username ? 3 : 2 }} spacing={3} alignItems="flex-end">
                    {value.auth_require_username && (
                      <FormControl isRequired>
                        <FormLabel fontSize="sm">绑定用户名</FormLabel>
                        <Input
                          size="sm"
                          value={enrollUsername}
                          onChange={(e) => setEnrollUsername(e.target.value)}
                          placeholder="例如: admin"
                        />
                      </FormControl>
                    )}
                    <FormControl>
                      <FormLabel fontSize="sm">设备备注名</FormLabel>
                      <Input
                        size="sm"
                        value={enrollDeviceName}
                        onChange={(e) => setEnrollDeviceName(e.target.value)}
                        placeholder="例如: MacBook Touch ID"
                      />
                    </FormControl>
                    <Button
                      size="sm"
                      colorScheme="blue"
                      leftIcon={<Icon as={FiKey} />}
                      isLoading={generatingToken || savingConfig}
                      onClick={handleGenerateEnrollLink}
                      isDisabled={!trimmedDomain}
                    >
                      生成绑定链接
                    </Button>
                  </SimpleGrid>

                  {enrollLink && (
                    <Box p={3} bg="blue.50" borderRadius="md" borderWidth="1px" borderColor="blue.200">
                      <VStack spacing={2} align="stretch">
                        <Text fontSize="xs" fontWeight="medium" color="blue.800">
                          一次性绑定链接（10 分钟内有效{enrollLink.username ? ` · 用户 ${enrollLink.username}` : ' · 无需用户名'}）：
                        </Text>
                        <Code p={2} fontSize="xs" wordBreak="break-all" borderRadius="sm">
                          {enrollLink.url}
                        </Code>
                        <HStack spacing={2}>
                          <Button
                            size="xs"
                            colorScheme="blue"
                            leftIcon={<Icon as={FiExternalLink} />}
                            onClick={() => window.open(enrollLink.url, '_blank', 'noopener')}
                          >
                            打开绑定页面
                          </Button>
                          <Button
                            size="xs"
                            variant="outline"
                            leftIcon={<Icon as={FiCopy} />}
                            onClick={handleCopyLink}
                          >
                            复制链接
                          </Button>
                        </HStack>
                      </VStack>
                    </Box>
                  )}
                </VStack>
              </Box>
            )}

            {/* 登录有效期与会话设置 */}
            <Box p={4} borderWidth="1px" borderRadius="md" bg="gray.50">
              <VStack spacing={4} align="stretch">
                <Flex justify="space-between" align="center" wrap="wrap" gap={2}>
                  <HStack spacing={2}>
                    <Icon as={FiClock} color="blue.500" />
                    <Text fontWeight="semibold" fontSize="sm">
                      登录有效期与自动续期
                    </Text>
                  </HStack>
                  <HStack spacing={2} wrap="wrap">
                    <Badge colorScheme="blue" px={2} py={0.5} borderRadius="md">
                      当前有效期：{formatSessionDuration(value.auth_session_timeout)}
                    </Badge>
                    <Badge
                      colorScheme={value.auth_session_sliding ? 'green' : 'gray'}
                      px={2}
                      py={0.5}
                      borderRadius="md"
                    >
                      {value.auth_session_sliding ? '有请求自动续期' : '固定时长过期'}
                    </Badge>
                  </HStack>
                </Flex>

                <FormControl>
                  <FormLabel fontSize="sm" mb={2}>
                    快速选择登录有效期
                  </FormLabel>
                  <Wrap spacing={2}>
                    {SESSION_TIMEOUT_PRESETS.map((preset) => {
                      const active = value.auth_session_timeout === preset.seconds
                      return (
                        <WrapItem key={preset.seconds}>
                          <Button
                            size="xs"
                            variant={active ? 'solid' : 'outline'}
                            colorScheme={active ? 'blue' : 'gray'}
                            bg={active ? undefined : 'white'}
                            onClick={() => handleSelectTimeoutPreset(preset.seconds)}
                          >
                            {preset.label}
                          </Button>
                        </WrapItem>
                      )
                    })}
                  </Wrap>
                </FormControl>

                <SimpleGrid columns={{ base: 1, md: 2 }} spacing={4}>
                  <FormControl>
                    <FormLabel fontSize="sm">自定义登录有效期</FormLabel>
                    <HStack spacing={2}>
                      <Input
                        type="number"
                        bg="white"
                        value={durationText}
                        onChange={(e) => handleDurationTextChange(e.target.value)}
                        onBlur={handleDurationBlur}
                        min={1}
                        step={1}
                      />
                      <Select
                        bg="white"
                        w="120px"
                        flexShrink={0}
                        value={durationUnit}
                        onChange={(e) => handleDurationUnitChange(e.target.value as DurationUnit)}
                      >
                        <option value="minutes">分钟</option>
                        <option value="hours">小时</option>
                        <option value="days">天</option>
                        <option value="seconds">秒</option>
                      </Select>
                    </HStack>
                    <FormHelperText>
                      默认 24 小时（86400 秒），支持 1 分钟至 365 天（当前 {value.auth_session_timeout} 秒）
                    </FormHelperText>
                  </FormControl>

                  <FormControl>
                    <FormLabel fontSize="sm">Cookie 域名</FormLabel>
                    <Input
                      bg="white"
                      value={value.auth_cookie_domain}
                      onChange={(e) => updateField('auth_cookie_domain', e.target.value)}
                      placeholder={trimmedDomain || '.example.com'}
                    />
                    <FormHelperText>留空则默认使用当前站点域名</FormHelperText>
                  </FormControl>
                </SimpleGrid>

                <Box p={3} bg="white" borderWidth="1px" borderRadius="md" borderColor="gray.200">
                  <HStack justify="space-between" align="flex-start" spacing={4}>
                    <Box>
                      <FormLabel mb={0.5} fontSize="sm" fontWeight="medium">
                        有请求时自动刷新登录有效期（滑动过期）
                      </FormLabel>
                      <Text fontSize="xs" color="gray.600">
                        {value.auth_session_sliding
                          ? `已开启：只要在 ${formatSessionDuration(value.auth_session_timeout)} 内有任意访问请求，登录状态和浏览器 Cookie 会自动再往后顺延 ${formatSessionDuration(value.auth_session_timeout)}；连续无请求超过该时长后才需重新登录。`
                          : `已关闭：采用固定过期时间，登录满 ${formatSessionDuration(value.auth_session_timeout)} 后无论是否持续访问都需要重新登录。`}
                      </Text>
                    </Box>
                    <Switch
                      mt={0.5}
                      colorScheme="blue"
                      isChecked={value.auth_session_sliding}
                      onChange={(e) => updateField('auth_session_sliding', e.target.checked)}
                    />
                  </HStack>
                </Box>
              </VStack>
            </Box>

            {/* 保护范围与路径规则（支持全站保护+公开例外 / 默认公开+按路径保护） */}
            <Box p={4} borderWidth="1px" borderRadius="md" bg="gray.50">
              <VStack spacing={4} align="stretch">
                <Flex justify="space-between" align="center" wrap="wrap" gap={2}>
                  <HStack spacing={2}>
                    <Icon
                      as={isProtectPathsMode ? FiLock : FiUnlock}
                      color={isProtectPathsMode ? 'blue.500' : 'teal.500'}
                    />
                    <Text fontWeight="semibold" fontSize="sm">
                      保护范围与路径规则（URI 级别控制）
                    </Text>
                  </HStack>
                  <Badge
                    colorScheme={
                      isProtectPathsMode
                        ? activePathRules.length > 0
                          ? 'blue'
                          : 'orange'
                        : activePathRules.length > 0
                          ? 'teal'
                          : 'gray'
                    }
                    px={2}
                    py={0.5}
                    borderRadius="md"
                  >
                    {isProtectPathsMode
                      ? activePathRules.length > 0
                        ? `默认公开 · 保护 ${activePathRules.length} 条路径`
                        : '默认公开 · 请添加受保护路径'
                      : activePathRules.length > 0
                        ? `全站保护 · 放行 ${activePathRules.length} 条路径`
                        : '整站受保护'}
                  </Badge>
                </Flex>

                {/* 保护范围二选一 */}
                <SimpleGrid columns={{ base: 1, md: 2 }} spacing={3}>
                  <Box
                    p={3}
                    borderWidth="2px"
                    borderRadius="md"
                    cursor="pointer"
                    bg={!isProtectPathsMode ? 'teal.50' : 'white'}
                    borderColor={!isProtectPathsMode ? 'teal.500' : 'gray.200'}
                    transition="all 0.15s"
                    onClick={() => handleSelectAuthScope('protect_all')}
                  >
                    <HStack justify="space-between" mb={1}>
                      <HStack spacing={2}>
                        <Icon as={FiShield} color={!isProtectPathsMode ? 'teal.600' : 'gray.500'} />
                        <Text fontWeight="semibold" fontSize="sm">
                          全站保护，排除公开路径
                        </Text>
                      </HStack>
                      <Badge colorScheme={!isProtectPathsMode ? 'teal' : 'gray'} fontSize="xs">
                        默认
                      </Badge>
                    </HStack>
                    <Text fontSize="xs" color="gray.600">
                      默认整站需登录认证，仅放行下方白名单中的少数公开接口（如 /mcp、=/health）。
                    </Text>
                  </Box>

                  <Box
                    p={3}
                    borderWidth="2px"
                    borderRadius="md"
                    cursor="pointer"
                    bg={isProtectPathsMode ? 'blue.50' : 'white'}
                    borderColor={isProtectPathsMode ? 'blue.500' : 'gray.200'}
                    transition="all 0.15s"
                    onClick={() => handleSelectAuthScope('protect_paths')}
                  >
                    <HStack justify="space-between" mb={1}>
                      <HStack spacing={2}>
                        <Icon as={FiLock} color={isProtectPathsMode ? 'blue.600' : 'gray.500'} />
                        <Text fontWeight="semibold" fontSize="sm">
                          全站公开，仅保护指定路径
                        </Text>
                      </HStack>
                      <Badge colorScheme={isProtectPathsMode ? 'blue' : 'gray'} fontSize="xs">
                        按路径保护
                      </Badge>
                    </HStack>
                    <Text fontSize="xs" color="gray.600">
                      站点默认匿名公开，仅对下方指定的后台或敏感路径（如 /admin、/dashboard）强制登录。
                    </Text>
                  </Box>
                </SimpleGrid>

                <Text fontSize="xs" color="gray.600">
                  {isProtectPathsMode ? (
                    <>
                      命中以下规则的请求需先通过 SSLcat 登录认证，其余路径直接公开访问。前缀模式按路径段匹配，例如{' '}
                      <Code fontSize="xs">/admin</Code> 会保护 <Code fontSize="xs">/admin</Code> 和{' '}
                      <Code fontSize="xs">/admin/*</Code>，不影响 <Code fontSize="xs">/admin-public</Code>；以{' '}
                      <Code fontSize="xs">=</Code> 开头表示仅精确匹配。
                    </>
                  ) : (
                    <>
                      放行指定 URI 前缀或精确路径，使其跳过 SSLcat 网页登录页直接透传给后端（适用于 MCP 接口、Webhook、健康检查等无头调用场景）。
                      前缀模式按路径段匹配，例如 <Code fontSize="xs">/mcp</Code> 会放行{' '}
                      <Code fontSize="xs">/mcp</Code> 和 <Code fontSize="xs">/mcp/*</Code>，但不会误放行{' '}
                      <Code fontSize="xs">/mcp-admin</Code>；以 <Code fontSize="xs">=</Code> 开头表示仅精确匹配。
                    </>
                  )}
                </Text>

                {/* 常用路径一键添加 */}
                <FormControl>
                  <FormLabel fontSize="xs" color="gray.600" mb={1.5}>
                    {isProtectPathsMode
                      ? '常用受保护路径一键添加（点击添加或取消）'
                      : '常用公开路径一键放行（点击添加或取消）'}
                  </FormLabel>
                  <Wrap spacing={2}>
                    {activePathPresets.map((preset) => {
                      const active = activePathRules.includes(preset.rule)
                      return (
                        <WrapItem key={preset.rule}>
                          <Button
                            size="xs"
                            variant={active ? 'solid' : 'outline'}
                            colorScheme={
                              active ? (isProtectPathsMode ? 'blue' : 'teal') : 'gray'
                            }
                            bg={active ? undefined : 'white'}
                            onClick={() => handleTogglePresetPathRule(preset.rule)}
                          >
                            {preset.label} · {preset.hint}
                          </Button>
                        </WrapItem>
                      )
                    })}
                  </Wrap>
                </FormControl>

                {/* 自定义路径输入 */}
                <FormControl isInvalid={Boolean(publicPathError)}>
                  <FormLabel fontSize="xs" color="gray.600" mb={1.5}>
                    {isProtectPathsMode
                      ? '添加需要保护的路径（支持逗号或换行批量粘贴）'
                      : '添加自定义公开路径（支持逗号或换行批量粘贴）'}
                  </FormLabel>
                  <HStack spacing={2} align="stretch">
                    <Select
                      size="sm"
                      bg="white"
                      w="130px"
                      flexShrink={0}
                      value={publicPathMode}
                      onChange={(e) =>
                        setPublicPathMode(e.target.value as 'prefix' | 'exact')
                      }
                    >
                      <option value="prefix">前缀匹配</option>
                      <option value="exact">精确匹配 (=)</option>
                    </Select>
                    <Input
                      size="sm"
                      bg="white"
                      value={publicPathInput}
                      onChange={(e) => {
                        setPublicPathInput(e.target.value)
                        if (publicPathError) setPublicPathError(null)
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault()
                          handleAddPathRule()
                        }
                      }}
                      placeholder={
                        isProtectPathsMode
                          ? publicPathMode === 'exact'
                            ? '例如: /debug 或 /'
                            : '例如: /admin 或 /api/admin'
                          : publicPathMode === 'exact'
                            ? '例如: /health 或 /robots.txt'
                            : '例如: /mcp 或 /api/public'
                      }
                    />
                    <Button
                      size="sm"
                      colorScheme={isProtectPathsMode ? 'blue' : 'teal'}
                      leftIcon={<Icon as={FiPlus} />}
                      flexShrink={0}
                      onClick={handleAddPathRule}
                      isDisabled={!publicPathInput.trim()}
                    >
                      添加
                    </Button>
                  </HStack>
                  {publicPathError && (
                    <Text fontSize="xs" color="red.500" mt={1}>
                      {publicPathError}
                    </Text>
                  )}
                </FormControl>

                {/* 已添加路径列表 */}
                {activePathRules.length > 0 ? (
                  <VStack spacing={2} align="stretch">
                    {activePathRules.map((rule) => {
                      const isExact = rule.startsWith('=')
                      return (
                        <Flex
                          key={rule}
                          px={3}
                          py={2}
                          bg="white"
                          borderWidth="1px"
                          borderColor="gray.200"
                          borderRadius="md"
                          justify="space-between"
                          align="center"
                          gap={2}
                          wrap="wrap"
                        >
                          <HStack spacing={2} wrap="wrap">
                            <Badge
                              colorScheme={
                                isExact
                                  ? 'purple'
                                  : isProtectPathsMode
                                    ? 'blue'
                                    : 'teal'
                              }
                              cursor="pointer"
                              title="点击切换前缀 / 精确匹配"
                              onClick={() => handleTogglePathRuleExact(rule)}
                            >
                              {isExact ? '精确' : '前缀'}
                            </Badge>
                            <Code fontSize="xs" fontWeight="semibold">
                              {rule}
                            </Code>
                            <Text fontSize="xs" color="gray.500">
                              {describeAuthPathRule(rule)}
                            </Text>
                          </HStack>
                          <IconButton
                            aria-label={`删除路径规则 ${rule}`}
                            icon={<Icon as={FiTrash2} />}
                            size="xs"
                            colorScheme="red"
                            variant="ghost"
                            onClick={() => handleRemovePathRule(rule)}
                          />
                        </Flex>
                      )
                    })}
                  </VStack>
                ) : (
                  isProtectPathsMode && (
                    <Alert status="warning" borderRadius="md" py={2}>
                      <AlertIcon />
                      <Text fontSize="xs">
                        已选择「全站公开，仅保护指定路径」模式，请至少添加 1 条需要保护的路径（例如 <Code fontSize="xs">/admin</Code>），否则无法保存。
                      </Text>
                    </Alert>
                  )
                )}

                {/* 实时路径匹配测试器 */}
                <Box p={3} bg="white" borderWidth="1px" borderRadius="md" borderColor="gray.200">
                  <VStack spacing={2} align="stretch">
                    <HStack spacing={1.5}>
                      <Icon as={FiSearch} color="gray.500" boxSize={3.5} />
                      <Text fontSize="xs" fontWeight="medium" color="gray.700">
                        实时路径匹配测试
                      </Text>
                    </HStack>
                    <Input
                      size="sm"
                      value={testPathInput}
                      onChange={(e) => setTestPathInput(e.target.value)}
                      placeholder={
                        isProtectPathsMode
                          ? '输入待测路径即时验证，例如 /admin/users、/posts/1、/public/../admin'
                          : '输入待测路径即时验证，例如 /mcp/v1、/mcp-admin、/mcp/../secret'
                      }
                    />
                    {pathTestResult.status !== 'empty' && (
                      <HStack spacing={2} align="center" wrap="wrap">
                        <Badge
                          colorScheme={
                            pathTestResult.status === 'public'
                              ? 'green'
                              : pathTestResult.status === 'unsafe'
                                ? 'red'
                                : 'blue'
                          }
                        >
                          {pathTestResult.status === 'public'
                            ? '免认证放行'
                            : pathTestResult.status === 'unsafe'
                              ? '强制登录（非法路径）'
                              : '需要登录'}
                        </Badge>
                        <Text fontSize="xs" color="gray.600">
                          {pathTestResult.reason}
                        </Text>
                      </HStack>
                    )}
                  </VStack>
                </Box>

                {!isProtectPathsMode && activePathRules.length > 0 && (
                  <Alert status="warning" borderRadius="md" py={2}>
                    <AlertIcon />
                    <Text fontSize="xs">
                      安全提示：公开路径将绕过 SSLcat 访问控制页面，请确认对应后端接口已具备独立鉴权（如 Bearer Token、API Key、签名校验）或允许匿名访问。
                    </Text>
                  </Alert>
                )}
                {isProtectPathsMode && activePathRules.length > 0 && (
                  <Alert status="info" borderRadius="md" py={2}>
                    <AlertIcon />
                    <Text fontSize="xs">
                      安全保护：未命中上述规则的路径默认匿名可访问；如请求包含 <Code fontSize="xs">..</Code> 或编码路径穿越字符，将自动触发安全兜底强制要求登录。
                    </Text>
                  </Alert>
                )}
              </VStack>
            </Box>
          </VStack>
        )}
      </VStack>
    </Box>
  )
}

export default SiteAccessControl
