import React, { useState, useEffect, useCallback } from 'react'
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
} from 'react-icons/fi'
import { buildApiPath } from '../contexts/ConfigContext'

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
  auth_cookie_domain: string
}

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
}

export const defaultSiteAccessControl = (): SiteAccessControlValue => ({
  auth_enabled: false,
  auth_require_username: true,
  auth_password_enabled: true,
  auth_webauthn_enabled: false,
  auth_users: [{ username: '', password: '' }],
  auth_session_timeout: 3600,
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
    auth_session_timeout: item?.auth_session_timeout || 3600,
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
    auth_session_timeout: value.auth_session_timeout || 3600,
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
  return null
}

const SiteAccessControl: React.FC<SiteAccessControlProps> = ({
  domain,
  value,
  onChange,
  adminPrefix,
  title = '访问控制',
}) => {
  const toast = useToast()
  const [credentials, setCredentials] = useState<SiteWebAuthnCredential[]>([])
  const [loadingCreds, setLoadingCreds] = useState(false)
  const [enrollUsername, setEnrollUsername] = useState('')
  const [enrollDeviceName, setEnrollDeviceName] = useState('')
  const [generatingToken, setGeneratingToken] = useState(false)
  const [enrollLink, setEnrollLink] = useState<{
    url: string
    expires_at: string
    username: string
  } | null>(null)

  const trimmedDomain = domain.trim()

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
        description: '当前开启了“需要用户名”，绑定指纹时需指定所属用户名',
        status: 'warning',
        duration: 3000,
        isClosable: true,
      })
      return
    }

    setGeneratingToken(true)
    try {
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
        title: '已生成指纹绑定链接',
        description: '请点击“打开绑定页面”或复制链接到目标设备打开（10 分钟内有效）',
        status: 'success',
        duration: 4000,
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
    if (value.auth_password_enabled) {
      parts.push(value.auth_require_username ? '用户名 + 密码' : '仅密码（无需用户名）')
    }
    if (value.auth_webauthn_enabled) {
      parts.push(value.auth_require_username ? '用户名 + 指纹 / Passkey' : '仅指纹 / Passkey（无需用户名）')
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
              访问站点前需通过网页认证，支持密码、仅密码、用户名+指纹及免用户名指纹登录
            </Text>
          </Box>
          <Switch
            isChecked={value.auth_enabled}
            onChange={(e) => updateField('auth_enabled', e.target.checked)}
          />
        </HStack>

        {value.auth_enabled && (
          <VStack spacing={4} align="stretch" pl={{ base: 0, md: 2 }}>
            {/* 认证方式开关 */}
            <Box p={4} borderWidth="1px" borderRadius="md" bg="gray.50">
              <VStack spacing={3} align="stretch">
                <Flex justify="space-between" align="center" wrap="wrap" gap={2}>
                  <Text fontWeight="semibold" fontSize="sm">
                    认证方式设置
                  </Text>
                  <HStack spacing={2} wrap="wrap">
                    {modeSummary.length > 0 ? (
                      modeSummary.map((label) => (
                        <Badge key={label} colorScheme="blue" px={2} py={0.5} borderRadius="md">
                          {label}
                        </Badge>
                      ))
                    ) : (
                      <Badge colorScheme="red" px={2} py={0.5} borderRadius="md">
                        未选择认证方式
                      </Badge>
                    )}
                  </HStack>
                </Flex>

                <SimpleGrid columns={{ base: 1, md: 3 }} spacing={4} pt={1}>
                  <FormControl display="flex" alignItems="center" justifyContent="space-between">
                    <Box pr={2}>
                      <FormLabel mb={0} fontSize="sm">
                        需要用户名
                      </FormLabel>
                      <Text fontSize="xs" color="gray.500">
                        关闭后仅需密码或仅需指纹
                      </Text>
                    </Box>
                    <Switch
                      isChecked={value.auth_require_username}
                      onChange={(e) => updateField('auth_require_username', e.target.checked)}
                    />
                  </FormControl>

                  <FormControl display="flex" alignItems="center" justifyContent="space-between">
                    <Box pr={2}>
                      <FormLabel mb={0} fontSize="sm">
                        密码登录
                      </FormLabel>
                      <Text fontSize="xs" color="gray.500">
                        {value.auth_require_username ? '用户名 + 密码验证' : '输入密码即可放行'}
                      </Text>
                    </Box>
                    <Switch
                      isChecked={value.auth_password_enabled}
                      onChange={(e) => updateField('auth_password_enabled', e.target.checked)}
                    />
                  </FormControl>

                  <FormControl display="flex" alignItems="center" justifyContent="space-between">
                    <Box pr={2}>
                      <FormLabel mb={0} fontSize="sm">
                        指纹 / Passkey 登录
                      </FormLabel>
                      <Text fontSize="xs" color="gray.500">
                        Touch ID / Face ID / 安全密钥
                      </Text>
                    </Box>
                    <Switch
                      isChecked={value.auth_webauthn_enabled}
                      onChange={(e) => updateField('auth_webauthn_enabled', e.target.checked)}
                    />
                  </FormControl>
                </SimpleGrid>

                {!value.auth_password_enabled && !value.auth_webauthn_enabled && (
                  <Alert status="warning" borderRadius="md" py={2}>
                    <AlertIcon />
                    <Text fontSize="sm">请至少开启“密码登录”或“指纹 / Passkey 登录”中的一项</Text>
                  </Alert>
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
                      : '已开启免用户名模式：只需配置访问密码，访客输入任一密码即可访问'}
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
                    点击下方按钮生成一次性绑定链接并在目标设备打开即可完成指纹 / 面容注册。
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
                      isLoading={generatingToken}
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

            {/* 会话设置 */}
            <SimpleGrid columns={{ base: 1, md: 2 }} spacing={4}>
              <FormControl>
                <FormLabel fontSize="sm">会话超时 (秒)</FormLabel>
                <Input
                  type="number"
                  value={value.auth_session_timeout}
                  onChange={(e) =>
                    updateField('auth_session_timeout', parseInt(e.target.value, 10) || 3600)
                  }
                  min={60}
                />
                <FormHelperText>登录后的有效时长，默认 3600 秒（1 小时）</FormHelperText>
              </FormControl>
              <FormControl>
                <FormLabel fontSize="sm">Cookie 域名</FormLabel>
                <Input
                  value={value.auth_cookie_domain}
                  onChange={(e) => updateField('auth_cookie_domain', e.target.value)}
                  placeholder={trimmedDomain || '.example.com'}
                />
                <FormHelperText>留空则默认使用当前站点域名</FormHelperText>
              </FormControl>
            </SimpleGrid>
          </VStack>
        )}
      </VStack>
    </Box>
  )
}

export default SiteAccessControl
