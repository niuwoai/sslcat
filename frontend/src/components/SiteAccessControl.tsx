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

export interface SiteAccessControlValue {
  auth_enabled: boolean
  auth_require_username: boolean
  auth_password_enabled: boolean
  auth_webauthn_enabled: boolean
  auth_users: SiteAuthUser[]
  auth_session_timeout: number
  auth_session_sliding: boolean
  auth_cookie_domain: string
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
})

export const parseSiteAccessControlFromApi = (item: any): SiteAccessControlValue => {
  const authUsers: SiteAuthUser[] =
    Array.isArray(item?.auth_users) && item.auth_users.length > 0
      ? item.auth_users.map((u: any) => ({
          username: u?.username ?? '',
          password: u?.password ?? '',
        }))
      : [{ username: '', password: '' }]

  return {
    auth_enabled: item?.auth_enabled ?? false,
    auth_require_username: item?.auth_require_username ?? true,
    auth_password_enabled: item?.auth_password_enabled ?? true,
    auth_webauthn_enabled: item?.auth_webauthn_enabled ?? false,
    auth_users: authUsers,
    auth_session_timeout: item?.auth_session_timeout || DEFAULT_AUTH_SESSION_TIMEOUT,
    auth_session_sliding: item?.auth_session_sliding ?? true,
    auth_cookie_domain: item?.auth_cookie_domain || '',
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

  return {
    auth_enabled: value.auth_enabled,
    auth_require_username: value.auth_require_username,
    auth_password_enabled: value.auth_password_enabled,
    auth_webauthn_enabled: value.auth_webauthn_enabled,
    auth_users: filteredUsers,
    auth_session_timeout: value.auth_session_timeout || DEFAULT_AUTH_SESSION_TIMEOUT,
    auth_session_sliding: value.auth_session_sliding,
    auth_cookie_domain: value.auth_cookie_domain.trim() || fallbackDomain.trim(),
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
          </VStack>
        )}
      </VStack>
    </Box>
  )
}

export default SiteAccessControl
