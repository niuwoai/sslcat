import React, { useState, useEffect } from 'react'
import {
  Box,
  Heading,
  Button,
  Card,
  CardBody,
  FormControl,
  FormLabel,
  FormHelperText,
  Input,
  Select,
  Switch,
  HStack,
  VStack,
  Icon,
  useToast,
  Text,
  Divider,
  Alert,
  AlertIcon,
  Flex,
  SimpleGrid,
} from '@chakra-ui/react'
import { FiArrowLeft, FiZap, FiGlobe, FiShield, FiSave, FiPlus, FiClock, FiSettings } from 'react-icons/fi'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useConfig, buildPath, buildApiPath } from '../contexts/ConfigContext'
import { useTranslation } from '../hooks/useLanguage'
import HeaderEditor from '../components/HeaderEditor'
import { CORS_PRESET } from '../constants/cors'
import BackendConfig from '../components/BackendConfig'
import WebSocketConfig from '../components/WebSocketConfig'
import PathPrefixRulesConfig from '../components/PathPrefixRulesConfig'
import BotDetectionConfig from '../components/BotDetectionConfig'
import SiteRoutingFlowDiagram from '../components/SiteRoutingFlowDiagram'
import SiteAccessControl, {
  SiteAccessControlValue,
  defaultSiteAccessControl,
  parseSiteAccessControlFromApi,
  buildSiteAccessControlPayload,
  validateSiteAccessControl,
} from '../components/SiteAccessControl'
import { detectProxyLoopInBackends } from '../utils/proxyLoopDetection'

interface ProxyAuthUser {
  username: string
  password: string
}

interface ProxyBackend {
  id: string
  host: string
  port: number
  weight: number
  priority: number
  enabled: boolean
  health_check_enabled: boolean
  health_check_path: string
  health_check_interval: number
  health_check_timeout: number
  health_check_method: string
  expected_status_code: number
  max_retries: number
  retry_interval: number
  failure_threshold: number
  recovery_threshold: number
  connect_timeout: number
  read_timeout: number
  write_timeout: number
  keep_alive_timeout: number
  max_connections: number
  tls_enabled: boolean
  tls_insecure: boolean
}

interface ProxyRuleForm {
  domain: string
  enabled: boolean
  ssl_only: boolean
  
  // 路径前缀匹配配置
  path_prefixes: string[]
  path_exact: boolean
  unmatched_behavior: string
  unmatched_redirect_url: string
  
  // 路径前缀规则配置（支持多组配置）
  path_prefix_rules: Array<{
    name: string
    description: string
    enabled: boolean
    prefixes: string[]
    exact: boolean
    backends: ProxyBackend[]
    load_balancer_algorithm: string
    session_affinity_enabled: boolean
    session_affinity_method: string
    session_affinity_cookie: string
    session_affinity_header: string
    session_affinity_ttl: number
    health_check_enabled: boolean
    health_check_path: string
    health_check_interval: number
    health_check_timeout: number
    health_check_method: string
    expected_status_code: number
    failover_enabled: boolean
    max_retries: number
    retry_interval: number
    failure_threshold: number
    recovery_threshold: number
  }>
  
  // 统一后端配置
  backends: ProxyBackend[]
  
  // 负载均衡配置（自动启用）
  load_balancer_algorithm: string
  
  // 上游调试 header
  upstream_debug_headers: boolean
  
  // 会话保持配置
  session_affinity_enabled: boolean
  session_affinity_method: string
  session_affinity_cookie: string
  session_affinity_header: string
  session_affinity_ttl: number
  
  // 健康检查配置
  health_check_enabled: boolean
  health_check_path: string
  health_check_interval: number
  health_check_timeout: number
  health_check_method: string
  expected_status_code: number
  
  // 故障转移配置
  failover_enabled: boolean
  max_retries: number
  retry_interval: number
  failure_threshold: number
  recovery_threshold: number
  
  // 类CDN设置
  cdn_mode_enabled: boolean
  cdn_enabled: boolean
  cdn_preset: string
  cdn_ttl_seconds: number
  // HTTP Host头部优化
  optimize_host_header: boolean
  // 访问控制字段
  access_control: SiteAccessControlValue
  // 代理超时配置
  connect_timeout_sec: number
  keep_alive_timeout_sec: number
  idle_timeout_sec: number
  
  // WAF 配置
  waf_enabled?: boolean | null
  
  // 性能监控配置
  enable_tracing: boolean
  enable_metrics: boolean
  tls_handshake_timeout_sec: number
  expect_continue_timeout_sec: number
  health_check_timeout_sec: number
  // WebSocket优化配置
  websocket_optimized: boolean
  websocket_buffer_size: number
  websocket_read_timeout: number
  websocket_write_timeout: number
  websocket_ping_interval: number
    upstream_request_headers: Record<string, string>
    response_headers: Record<string, string>
    access_log_enabled: boolean | null
    access_log_path: string
    error_log_enabled: boolean | null
    error_log_path: string
    http2_enabled: boolean | null
    http3_enabled: boolean | null
}

const ProxyEdit: React.FC = () => {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const toast = useToast()
  const [loading, setLoading] = useState(false)
  const [initialLoading, setInitialLoading] = useState(true)
  const [savedAccessControl, setSavedAccessControl] = useState<SiteAccessControlValue | null>(null)
  const [pathPrefixesInput, setPathPrefixesInput] = useState('')
  const [globalUnmatchedBehavior, setGlobalUnmatchedBehavior] = useState('503')
  const [globalUnmatchedRedirectURL, setGlobalUnmatchedRedirectURL] = useState('')
  const { adminPrefix } = useConfig()
  const t = useTranslation()
  
  const domain = searchParams.get('domain') || ''
  
  const [formData, setFormData] = useState<ProxyRuleForm>({
    domain: '',
    enabled: true,
    ssl_only: true,
    
    // 路径前缀匹配配置
    path_prefixes: [],
    path_exact: false,
    unmatched_behavior: '',
    unmatched_redirect_url: '',
    
    // 路径前缀规则配置
    path_prefix_rules: [],
    
    // 统一后端配置（至少一个后端）
    backends: [
      {
        id: '',
        host: '',
        port: 80,
        weight: 1,
        priority: 0,
        enabled: true,
        health_check_enabled: false,
        health_check_path: '/health',
        health_check_interval: 30,
        health_check_timeout: 5,
        health_check_method: 'GET',
        expected_status_code: 200,
        max_retries: 3,
        retry_interval: 1,
        failure_threshold: 3,
        recovery_threshold: 2,
        connect_timeout: 30,
        read_timeout: 30,
        write_timeout: 30,
        keep_alive_timeout: 30,
        max_connections: 100,
        tls_enabled: false,
        tls_insecure: false
      }
    ],
    
    // 负载均衡配置（自动启用）
    load_balancer_algorithm: 'round_robin',
    
    // 上游调试 header
    upstream_debug_headers: false,
    
    // 会话保持配置
    session_affinity_enabled: false,
    session_affinity_method: 'ip',
    session_affinity_cookie: '',
    session_affinity_header: '',
    session_affinity_ttl: 3600,
    
    // 健康检查配置
    health_check_enabled: false,
    health_check_path: '/health',
    health_check_interval: 30,
    health_check_timeout: 5,
    health_check_method: 'GET',
    expected_status_code: 200,
    
    // 故障转移配置
    failover_enabled: true,
    max_retries: 3,
    retry_interval: 1,
    failure_threshold: 3,
    recovery_threshold: 2,
    
    // 类CDN设置
    cdn_mode_enabled: false,
    cdn_enabled: false,
    cdn_preset: '',
    cdn_ttl_seconds: 259200, // 默认72小时
    // HTTP Host头部优化
    optimize_host_header: false,
    // 访问控制字段
    access_control: defaultSiteAccessControl(),
    // 代理超时配置
    connect_timeout_sec: 30,
    keep_alive_timeout_sec: 30,
    idle_timeout_sec: 90,
    tls_handshake_timeout_sec: 10,
    expect_continue_timeout_sec: 1,
    health_check_timeout_sec: 5,
    // WebSocket优化配置
    websocket_optimized: true,
    websocket_buffer_size: 100,
    websocket_read_timeout: 30,
    // WAF 配置 (null 表示使用全局配置)
    waf_enabled: null,
    websocket_write_timeout: 10,
    websocket_ping_interval: 30,
    upstream_request_headers: {},
    response_headers: {},
    access_log_enabled: null as boolean | null,
    access_log_path: '',
    error_log_enabled: null as boolean | null,
    error_log_path: '',
    http2_enabled: null as boolean | null,
    http3_enabled: null as boolean | null,
    // 性能监控配置
    enable_tracing: false,
    enable_metrics: false,
  })

  // 加载现有规则数据
  useEffect(() => {
    const loadRuleData = async () => {
      if (!domain) {
        toast({
          title: '参数错误',
          description: '缺少域名参数',
          status: 'error',
          duration: 3000,
          isClosable: true,
        })
        navigate(buildPath(adminPrefix, '/proxy'))
        return
      }

      try {
        const response = await fetch(buildApiPath(adminPrefix, `/proxy/rule?domain=${encodeURIComponent(domain)}`), {
          method: 'GET',
          credentials: 'include',
        })

        if (!response.ok) {
          throw new Error(`HTTP error! status: ${response.status}`)
        }

        const data = await response.json()
        if (data && data.success && data.data) {
          const rule = data.data
          
          // 迁移逻辑：从旧格式到新格式
          let backends = rule.backends || []
          if (backends.length === 0) {
            // 从旧字段迁移
            if (rule.load_balancer_enabled && rule.load_balancer_backends && rule.load_balancer_backends.length > 0) {
              // 从负载均衡配置迁移
              backends = rule.load_balancer_backends
            } else if (rule.target) {
              // 从单后端配置迁移
              backends = [{
                id: `${rule.domain}_backend_1`,
                host: rule.target,
                port: rule.port || 80,
                weight: 1,
                priority: 0,
                enabled: true,
                health_check_enabled: false,
                health_check_path: '/health',
                health_check_interval: 30,
                health_check_timeout: 5,
                health_check_method: 'GET',
                expected_status_code: 200,
                max_retries: 3,
                retry_interval: 1,
                failure_threshold: 3,
                recovery_threshold: 2,
                connect_timeout: 30,
                read_timeout: 30,
                write_timeout: 30,
                keep_alive_timeout: 30,
                max_connections: 100,
                tls_enabled: false,
                tls_insecure: false
              }]
            }
          }
          
          const parsedAccessControl = parseSiteAccessControlFromApi(rule)
          setSavedAccessControl(parsedAccessControl)
          setPathPrefixesInput((rule.path_prefixes || []).join(', '))
          if (typeof data.global_unmatched_behavior === 'string') {
            setGlobalUnmatchedBehavior(data.global_unmatched_behavior || '503')
          }
          if (typeof data.global_unmatched_redirect_url === 'string') {
            setGlobalUnmatchedRedirectURL(data.global_unmatched_redirect_url)
          }
          setFormData({
            domain: rule.domain || '',
            enabled: rule.enabled ?? true,
            ssl_only: rule.ssl_only ?? true,
            
            // 路径前缀匹配配置
            path_prefixes: rule.path_prefixes || [],
            path_exact: rule.path_exact ?? false,
            unmatched_behavior: rule.unmatched_behavior || '',
            unmatched_redirect_url: rule.unmatched_redirect_url || '',
            
            // 路径前缀规则配置
            path_prefix_rules: rule.path_prefix_rules || [],
            
            // 统一后端配置
            backends: backends,
            
            // WAF 配置
            waf_enabled: rule.waf_enabled ?? null,
            
            // 负载均衡配置（自动启用）
            load_balancer_algorithm: rule.load_balancer_algorithm || 'round_robin',
            
            // 上游调试 header
            upstream_debug_headers: rule.upstream_debug_headers ?? false,
            
            // 会话保持配置
            session_affinity_enabled: rule.session_affinity_enabled ?? false,
            session_affinity_method: rule.session_affinity_method || 'ip',
            session_affinity_cookie: rule.session_affinity_cookie || '',
            session_affinity_header: rule.session_affinity_header || '',
            session_affinity_ttl: rule.session_affinity_ttl || 3600,
            
            // 健康检查配置
            health_check_enabled: rule.health_check_enabled ?? false,
            health_check_path: rule.health_check_path || '/health',
            health_check_interval: rule.health_check_interval || 30,
            health_check_timeout: rule.health_check_timeout || 5,
            health_check_method: rule.health_check_method || 'GET',
            expected_status_code: rule.expected_status_code || 200,
            
            // 故障转移配置
            failover_enabled: rule.failover_enabled ?? true,
            max_retries: rule.max_retries || 3,
            retry_interval: rule.retry_interval || 1,
            failure_threshold: rule.failure_threshold || 3,
            recovery_threshold: rule.recovery_threshold || 2,
            
            // 类CDN设置 - 如果CDN缓存或Host头部优化任一启用，则认为类CDN模式启用
            cdn_mode_enabled: (rule.cdn_enabled ?? false) || (rule.optimize_host_header ?? false),
            cdn_enabled: rule.cdn_enabled ?? false,
            cdn_preset: rule.cdn_preset || '',
            cdn_ttl_seconds: rule.cdn_ttl_seconds || 259200,
            // HTTP Host头部优化
            optimize_host_header: rule.optimize_host_header ?? false,
            // 访问控制字段
            access_control: parsedAccessControl,
            // 代理超时配置
            connect_timeout_sec: rule.connect_timeout_sec || 30,
            keep_alive_timeout_sec: rule.keep_alive_timeout_sec || 30,
            idle_timeout_sec: rule.idle_timeout_sec || 90,
            tls_handshake_timeout_sec: rule.tls_handshake_timeout_sec || 10,
            expect_continue_timeout_sec: rule.expect_continue_timeout_sec || 1,
            health_check_timeout_sec: rule.health_check_timeout_sec || 5,
            // WebSocket优化配置
            websocket_optimized: rule.websocket_optimized ?? true,
            websocket_buffer_size: rule.websocket_buffer_size || 100,
            websocket_read_timeout: rule.websocket_read_timeout || 30,
            websocket_write_timeout: rule.websocket_write_timeout || 10,
            websocket_ping_interval: rule.websocket_ping_interval || 30,
            upstream_request_headers: rule.upstream_request_headers || {},
            response_headers: rule.response_headers || {},
            
            // 性能监控配置
            enable_tracing: rule.enable_tracing || false,
            enable_metrics: rule.enable_metrics || false,
            // 访问日志覆盖
            access_log_enabled: rule.access_log_enabled ?? null,
            access_log_path: rule.access_log_path || '',
            // 错误日志覆盖
            error_log_enabled: rule.error_log_enabled ?? null,
            error_log_path: rule.error_log_path || '',
            // HTTP/2 覆盖
            http2_enabled: rule.http2_enabled ?? null,
            // HTTP/3 覆盖
            http3_enabled: rule.http3_enabled ?? null,
          })
        }
      } catch (error) {
        console.error('加载代理规则失败:', error)
        toast({
          title: '加载失败',
          description: error instanceof Error ? error.message : '未知错误',
          status: 'error',
          duration: 3000,
          isClosable: true,
        })
        navigate(buildPath(adminPrefix, '/proxy'))
      } finally {
        setInitialLoading(false)
      }
    }

    loadRuleData()
  }, [domain, adminPrefix, navigate, toast])

  const handleInputChange = (field: string, value: any) => {
    setFormData(prev => ({
      ...prev,
      [field]: value
    }))
  }

  // 后端服务器管理函数
  const handleBackendChange = (index: number, field: string, value: any) => {
    setFormData(prev => ({
      ...prev,
      backends: prev.backends.map((backend, i) => 
        i === index ? { ...backend, [field]: value } : backend
      )
    }))
  }

  const addBackend = () => {
    const newBackend: ProxyBackend = {
      id: `backend_${Date.now()}`,
      host: '',
      port: 8080,
      weight: 1,
      priority: 0,
      enabled: true,
      health_check_enabled: false,
      health_check_path: '/health',
      health_check_interval: 30,
      health_check_timeout: 5,
      health_check_method: 'GET',
      expected_status_code: 200,
      max_retries: 3,
      retry_interval: 1,
      failure_threshold: 3,
      recovery_threshold: 2,
      connect_timeout: 30,
      read_timeout: 30,
      write_timeout: 30,
      keep_alive_timeout: 30,
      max_connections: 100,
      tls_enabled: false,
      tls_insecure: false
    }
    setFormData(prev => ({
      ...prev,
      backends: [...prev.backends, newBackend]
    }))
  }

  const removeBackend = (index: number) => {
    if (formData.backends.length > 1) {
      setFormData(prev => ({
        ...prev,
        backends: prev.backends.filter((_, i) => i !== index)
      }))
    }
  }

  const applyCorsPreset = () => {
    setFormData(prev => ({
      ...prev,
      response_headers: {
        ...prev.response_headers,
        ...CORS_PRESET.response,
      },
    }))
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    
    // 检测代理循环
    const loopErrors = detectProxyLoopInBackends(formData.backends)
    if (loopErrors.length > 0) {
      toast({
        title: '配置错误',
        description: (
          <Box>
            <Text mb={2}>检测到代理循环配置，无法保存：</Text>
            {loopErrors.map((error, index) => (
              <Text key={index} fontSize="sm">• {error}</Text>
            ))}
          </Box>
        ),
        status: 'error',
        duration: 8000,
        isClosable: true,
      })
      return
    }
    
    const authErr = validateSiteAccessControl(formData.access_control)
    if (authErr) {
      toast({
        title: '访问控制配置错误',
        description: authErr,
        status: 'error',
        duration: 4000,
        isClosable: true,
      })
      return
    }

    setLoading(true)

    try {
      const response = await fetch(buildApiPath(adminPrefix, `/proxy/rule?domain=${encodeURIComponent(domain)}`), {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
        },
        credentials: 'include',
        body: JSON.stringify({
          domain: formData.domain,
          backends: formData.backends,
          enabled: formData.enabled,
          ssl_only: formData.ssl_only,
          path_prefixes: formData.path_prefixes,
          path_exact: formData.path_prefixes.length > 0 ? formData.path_exact : false,
          unmatched_behavior: formData.unmatched_behavior,
          unmatched_redirect_url: formData.unmatched_redirect_url,
          path_prefix_rules: formData.path_prefix_rules,
          upstream_debug_headers: formData.upstream_debug_headers,
          // WAF 配置
          waf_enabled: formData.waf_enabled,
          // 类CDN设置
          cdn_mode_enabled: formData.cdn_mode_enabled,
          cdn_enabled: formData.cdn_enabled,
          cdn_preset: formData.cdn_preset,
          cdn_ttl_seconds: formData.cdn_ttl_seconds,
          // HTTP Host头部优化
          optimize_host_header: formData.optimize_host_header,
          // 访问控制字段
          ...buildSiteAccessControlPayload(formData.access_control, formData.domain),
          upstream_request_headers: formData.upstream_request_headers,
          response_headers: formData.response_headers,
          access_log_enabled: formData.access_log_enabled,
          access_log_path: formData.access_log_path || undefined,
          error_log_enabled: formData.error_log_enabled,
          error_log_path: formData.error_log_path || undefined,
          http2_enabled: formData.http2_enabled,
          http3_enabled: formData.http3_enabled,
        }),
      })

      if (!response.ok) {
        let errMsg = `HTTP error! status: ${response.status}`
        try {
          const errData = await response.json()
          if (errData?.error) errMsg = errData.error
        } catch {
          // ignore
        }
        throw new Error(errMsg)
      }

      const data = await response.json()
      if (data.success) {
        toast({
          title: '更新成功',
          description: '代理规则已更新',
          status: 'success',
          duration: 3000,
          isClosable: true,
        })
        navigate(buildPath(adminPrefix, '/proxy'))
      } else {
        throw new Error(data.message || '更新失败')
      }
    } catch (error) {
      console.error('更新代理规则失败:', error)
      toast({
        title: '更新失败',
        description: error instanceof Error ? error.message : '未知错误',
        status: 'error',
        duration: 3000,
        isClosable: true,
      })
    } finally {
      setLoading(false)
    }
  }

  if (initialLoading) {
    return (
      <Box p={6}>
        <Flex align="center" justify="center" h="200px">
          <Text>加载中...</Text>
        </Flex>
      </Box>
    )
  }

  return (
    <Box p={6}>
      <VStack spacing={6} align="stretch">
        {/* 页面头部 */}
        <Flex align="center" justify="space-between">
          <HStack spacing={4}>
            <Button
              leftIcon={<Icon as={FiArrowLeft} />}
              variant="ghost"
              onClick={() => navigate(buildPath(adminPrefix, '/proxy'))}
            >
{t.common.back}
            </Button>
            <Heading size="lg">{t.proxy.editRule}</Heading>
          </HStack>
        </Flex>

        {/* 编辑表单 */}
        <Card>
          <CardBody>
            <form onSubmit={handleSubmit}>
              <VStack spacing={6} align="stretch">
                {/* 基本配置 */}
                <Box>
                  <Heading size="md" mb={4} display="flex" alignItems="center">
                    <Icon as={FiGlobe} mr={2} />
                    基本配置
                  </Heading>
                  <VStack spacing={4} align="stretch">
                    <FormControl isRequired>
                      <FormLabel>域名</FormLabel>
                      <Input
                        value={formData.domain}
                        onChange={(e) => handleInputChange('domain', e.target.value)}
                        placeholder={domain || "example.com"}
                        isDisabled
                      />
                      <Text fontSize="sm" color="gray.500" mt={1}>
                        域名不可修改
                      </Text>
                    </FormControl>

                    <FormControl>
                      <FormLabel>站点路径白名单（可选）</FormLabel>
                      <VStack spacing={3} align="stretch">
                        <Input
                          value={pathPrefixesInput}
                          onChange={(e) => {
                            const raw = e.target.value
                            setPathPrefixesInput(raw)
                            const prefixes = raw
                              .split(',')
                              .map((p) => p.trim())
                              .filter(Boolean)
                            handleInputChange('path_prefixes', prefixes)
                            if (prefixes.length === 0) {
                              handleInputChange('path_exact', false)
                            }
                          }}
                          placeholder="留空放行全部路径；多个用逗号分隔，例如 /mcp, /health"
                          fontFamily="mono"
                        />
                        <HStack spacing={6} flexWrap="wrap">
                          <HStack>
                            <Switch
                              isChecked={formData.path_exact}
                              isDisabled={formData.path_prefixes.length === 0}
                              onChange={(e) => handleInputChange('path_exact', e.target.checked)}
                            />
                            <Text fontSize="sm">精确匹配路径（如仅允许 /mcp，拒绝 /mcp/ 和 /mcpfoo）</Text>
                          </HStack>
                        </HStack>
                        <SimpleGrid columns={{ base: 1, md: 2 }} spacing={4}>
                          <FormControl>
                            <FormLabel fontSize="sm">未匹配路径响应策略</FormLabel>
                            <Select
                              value={formData.unmatched_behavior}
                              onChange={(e) => handleInputChange('unmatched_behavior', e.target.value)}
                            >
                              <option value="">继承全局 ({(globalUnmatchedBehavior || '503').toUpperCase()})</option>
                              <option value="404">404 Not Found（直接返回 404，不触达后端）</option>
                              <option value="503">503 Service Unavailable</option>
                              <option value="502">502 Bad Gateway</option>
                              <option value="302">302 重定向</option>
                              <option value="blank">200 空响应</option>
                            </Select>
                          </FormControl>
                          {formData.unmatched_behavior === '302' && (
                            <FormControl>
                              <FormLabel fontSize="sm">302 跳转目标 URL</FormLabel>
                              <Input
                                value={formData.unmatched_redirect_url}
                                onChange={(e) => handleInputChange('unmatched_redirect_url', e.target.value)}
                                placeholder={globalUnmatchedRedirectURL || 'https://example.com'}
                              />
                            </FormControl>
                          )}
                        </SimpleGrid>
                        <FormHelperText mt={0}>
                          配置白名单后，未命中路径及含 //、..、\、%2f 等异常路径将按上述策略直接拦截，不会转发后端或弹出登录页。
                        </FormHelperText>
                      </VStack>
                    </FormControl>

                  </VStack>
                </Box>

                {/* 实时流量分流走向预览图 */}
                <SiteRoutingFlowDiagram
                  domain={formData.domain}
                  enabled={formData.enabled}
                  sslOnly={formData.ssl_only}
                  pathPrefixes={formData.path_prefixes}
                  pathExact={formData.path_exact}
                  unmatchedBehavior={formData.unmatched_behavior}
                  unmatchedRedirectURL={formData.unmatched_redirect_url}
                  globalUnmatchedBehavior={globalUnmatchedBehavior}
                  globalUnmatchedRedirectURL={globalUnmatchedRedirectURL}
                  pathPrefixRules={formData.path_prefix_rules}
                  backends={formData.backends}
                  loadBalancerAlgorithm={formData.load_balancer_algorithm}
                  authEnabled={formData.access_control.auth_enabled}
                  authScope={formData.access_control.auth_scope}
                  authPublicPaths={formData.access_control.auth_public_paths}
                  authProtectedPaths={formData.access_control.auth_protected_paths}
                  compact
                />

                <Divider />

                <Box>
                  <Heading size="md" mb={4} display="flex" alignItems="center">
                    <Icon as={FiSettings} mr={2} />
                    自定义头部
                  </Heading>
                  <VStack align="stretch" spacing={6}>
                    <Box>
                      <Text fontWeight="medium" mb={2}>上游请求头</Text>
                      <HeaderEditor
                        value={formData.upstream_request_headers}
                        onChange={(headers) => handleInputChange('upstream_request_headers', headers)}
                        placeholderKey="X-Forwarded-For"
                        placeholderValue="client-ip"
                      />
                    </Box>
                    <Box>
                      <Flex justify="space-between" align="center" mb={2}>
                        <Text fontWeight="medium">响应头</Text>
                        <Button size="sm" variant="outline" onClick={applyCorsPreset}>一键填充 CORS 预设</Button>
                      </Flex>
                      <HeaderEditor
                        value={formData.response_headers}
                        onChange={(headers) => handleInputChange('response_headers', headers)}
                        placeholderKey="Access-Control-Allow-Origin"
                        placeholderValue="*"
                      />
                    </Box>
                  </VStack>
                </Box>

                {/* 路径前缀规则配置 */}
                <PathPrefixRulesConfig
                  pathPrefixRules={formData.path_prefix_rules}
                  onChange={(rules) => handleInputChange('path_prefix_rules', rules)}
                />

                <Divider />

                {/* 后端服务器配置 */}
                <BackendConfig
                  backends={formData.backends}
                  load_balancer_algorithm={formData.load_balancer_algorithm}
                  upstream_debug_headers={formData.upstream_debug_headers}
                  session_affinity_enabled={formData.session_affinity_enabled}
                  session_affinity_method={formData.session_affinity_method}
                  session_affinity_cookie={formData.session_affinity_cookie}
                  session_affinity_header={formData.session_affinity_header}
                  session_affinity_ttl={formData.session_affinity_ttl}
                  health_check_enabled={formData.health_check_enabled}
                  health_check_path={formData.health_check_path}
                  health_check_interval={formData.health_check_interval}
                  health_check_timeout={formData.health_check_timeout}
                  health_check_method={formData.health_check_method}
                  expected_status_code={formData.expected_status_code}
                  failover_enabled={formData.failover_enabled}
                  max_retries={formData.max_retries}
                  retry_interval={formData.retry_interval}
                  failure_threshold={formData.failure_threshold}
                  recovery_threshold={formData.recovery_threshold}
                  onFieldChange={handleInputChange}
                  onBackendChange={handleBackendChange}
                  onAddBackend={addBackend}
                  onRemoveBackend={removeBackend}
                />

                <Divider />

                {/* 安全配置 */}
                <Box>
                  <Heading size="md" mb={4} display="flex" alignItems="center">
                    <Icon as={FiShield} mr={2} />
                    安全配置
                  </Heading>
                  
                  <Alert status="info" mb={4}>
                    <AlertIcon />
                    <Box>
                      <Text fontWeight="bold" mb={1}>配置说明：</Text>
                      <Text fontSize="sm">
                        • <strong>启用规则</strong>：控制代理规则是否生效<br/>
                        • <strong>仅HTTPS</strong>：只允许HTTPS请求通过<br/>
                        • <strong>启用CDN缓存</strong>：开启缓存加速功能<br/>
                        • <strong>优化HTTP Host头部</strong>：使用目标地址域名作为Host头部，避免防盗链问题
                      </Text>
                    </Box>
                  </Alert>
                  <VStack spacing={4} align="stretch">
                    <HStack justify="space-between">
                      <FormLabel mb={0}>启用规则</FormLabel>
                      <Switch
                        isChecked={formData.enabled}
                        onChange={(e) => handleInputChange('enabled', e.target.checked)}
                      />
                    </HStack>

                    <HStack justify="space-between">
                      <FormLabel mb={0}>仅HTTPS</FormLabel>
                      <Switch
                        isChecked={formData.ssl_only}
                        onChange={(e) => handleInputChange('ssl_only', e.target.checked)}
                      />
                    </HStack>

                    <HStack justify="space-between">
                      <Box>
                        <FormLabel mb={1}>
                          <HStack>
                            <Icon as={FiShield} />
                            <Text>WAF 防护</Text>
                          </HStack>
                        </FormLabel>
                        <Text fontSize="sm" color="gray.500">
                          {formData.waf_enabled === null 
                            ? '使用全局 WAF 配置（默认）' 
                            : formData.waf_enabled 
                              ? '已为此域名启用 WAF' 
                              : '已为此域名禁用 WAF'}
                        </Text>
                      </Box>
                      <HStack>
                        <Button
                          size="sm"
                          variant={formData.waf_enabled === null ? 'solid' : 'outline'}
                          colorScheme={formData.waf_enabled === null ? 'blue' : 'gray'}
                          onClick={() => handleInputChange('waf_enabled', null)}
                        >
                          全局
                        </Button>
                        <Button
                          size="sm"
                          variant={formData.waf_enabled === true ? 'solid' : 'outline'}
                          colorScheme={formData.waf_enabled === true ? 'green' : 'gray'}
                          onClick={() => handleInputChange('waf_enabled', true)}
                        >
                          启用
                        </Button>
                        <Button
                          size="sm"
                          variant={formData.waf_enabled === false ? 'solid' : 'outline'}
                          colorScheme={formData.waf_enabled === false ? 'red' : 'gray'}
                          onClick={() => handleInputChange('waf_enabled', false)}
                        >
                          禁用
                        </Button>
                      </HStack>
                    </HStack>

                    <Box>
                      <FormLabel mb={2}>{t.proxyDetail.botDetection}</FormLabel>
                      <Text fontSize="sm" color="gray.500" mb={2}>
                        识别爬虫和自动化访问，可要求可疑请求完成滑块验证
                      </Text>
                      {(domain || formData.domain) ? (
                        <BotDetectionConfig domain={domain || formData.domain} />
                      ) : (
                        <Text fontSize="sm" color="gray.500">
                          请先保存规则并填写域名后配置
                        </Text>
                      )}
                    </Box>

                    <Box>
                      <FormLabel mb={2}>访问日志覆盖</FormLabel>
                      <Text fontSize="sm" color="gray.500" mb={2}>
                        可在此站点关闭访问日志或指定单独日志路径，留空则使用系统设置中的全局配置
                      </Text>
                      <VStack spacing={3} align="stretch">
                        <FormControl display="flex" alignItems="center">
                          <Switch
                            id="access-log-off"
                            isChecked={formData.access_log_enabled === false}
                            onChange={(e) => handleInputChange('access_log_enabled', e.target.checked ? false : null)}
                          />
                          <FormLabel htmlFor="access-log-off" mb="0" ml={2}>
                            关闭此站点访问日志
                          </FormLabel>
                        </FormControl>
                        <FormControl>
                          <FormLabel fontSize="sm">自定义访问日志路径（留空使用全局）</FormLabel>
                          <Input
                            value={formData.access_log_path}
                            onChange={(e) => handleInputChange('access_log_path', e.target.value)}
                            placeholder="./data/access-{yyyy}-{mm}-{dd}.log"
                            size="sm"
                          />
                          <FormHelperText fontSize="xs">支持日期占位符: {'{yyyy}'}, {'{mm}'}, {'{dd}'}, {'{HH}'}, {'{MM}'}, {'{SS}'} 等</FormHelperText>
                        </FormControl>
                      </VStack>
                    </Box>

                    <Box>
                      <FormLabel mb={2}>错误日志覆盖</FormLabel>
                      <Text fontSize="sm" color="gray.500" mb={2}>
                        可在此站点关闭错误日志或指定单独日志路径，留空则使用系统设置中的全局配置
                      </Text>
                      <VStack spacing={3} align="stretch">
                        <FormControl display="flex" alignItems="center">
                          <Switch
                            id="error-log-off"
                            isChecked={formData.error_log_enabled === false}
                            onChange={(e) => handleInputChange('error_log_enabled', e.target.checked ? false : null)}
                          />
                          <FormLabel htmlFor="error-log-off" mb="0" ml={2}>
                            关闭此站点错误日志
                          </FormLabel>
                        </FormControl>
                        <FormControl>
                          <FormLabel fontSize="sm">自定义错误日志路径（留空使用全局）</FormLabel>
                          <Input
                            value={formData.error_log_path}
                            onChange={(e) => handleInputChange('error_log_path', e.target.value)}
                            placeholder="./data/error-{yyyy}-{mm}-{dd}.log"
                            size="sm"
                          />
                          <FormHelperText fontSize="xs">支持日期占位符: {'{yyyy}'}, {'{mm}'}, {'{dd}'}, {'{HH}'}, {'{MM}'}, {'{SS}'} 等</FormHelperText>
                        </FormControl>
                      </VStack>
                    </Box>

                    <Box>
                      <FormLabel mb={2}>HTTP/2 覆盖</FormLabel>
                      <Text fontSize="sm" color="gray.500" mb={2}>
                        可在此站点覆盖全局 HTTP/2 设置，留空则使用系统设置中的全局配置
                      </Text>
                      <HStack>
                        <Button
                          size="sm"
                          variant={formData.http2_enabled === null ? 'solid' : 'outline'}
                          colorScheme={formData.http2_enabled === null ? 'blue' : 'gray'}
                          onClick={() => handleInputChange('http2_enabled', null)}
                        >
                          全局
                        </Button>
                        <Button
                          size="sm"
                          variant={formData.http2_enabled === true ? 'solid' : 'outline'}
                          colorScheme={formData.http2_enabled === true ? 'green' : 'gray'}
                          onClick={() => handleInputChange('http2_enabled', true)}
                        >
                          启用
                        </Button>
                        <Button
                          size="sm"
                          variant={formData.http2_enabled === false ? 'solid' : 'outline'}
                          colorScheme={formData.http2_enabled === false ? 'red' : 'gray'}
                          onClick={() => handleInputChange('http2_enabled', false)}
                        >
                          禁用
                        </Button>
                      </HStack>
                    </Box>

                    <Box>
                      <FormLabel mb={2}>HTTP/3 覆盖</FormLabel>
                      <Text fontSize="sm" color="gray.500" mb={2}>
                        可在此站点覆盖全局 HTTP/3 设置，留空则使用系统设置中的全局配置
                      </Text>
                      <HStack>
                        <Button
                          size="sm"
                          variant={formData.http3_enabled === null ? 'solid' : 'outline'}
                          colorScheme={formData.http3_enabled === null ? 'blue' : 'gray'}
                          onClick={() => handleInputChange('http3_enabled', null)}
                        >
                          全局
                        </Button>
                        <Button
                          size="sm"
                          variant={formData.http3_enabled === true ? 'solid' : 'outline'}
                          colorScheme={formData.http3_enabled === true ? 'green' : 'gray'}
                          onClick={() => handleInputChange('http3_enabled', true)}
                        >
                          启用
                        </Button>
                        <Button
                          size="sm"
                          variant={formData.http3_enabled === false ? 'solid' : 'outline'}
                          colorScheme={formData.http3_enabled === false ? 'red' : 'gray'}
                          onClick={() => handleInputChange('http3_enabled', false)}
                        >
                          禁用
                        </Button>
                      </HStack>
                    </Box>

                    <HStack justify="space-between">
                      <Box>
                        <FormLabel mb={1}>启用类CDN功能</FormLabel>
                        <Text fontSize="sm" color="gray.500">
                          启用CDN缓存和Host头部优化功能
                        </Text>
                      </Box>
                      <Switch
                        isChecked={formData.cdn_mode_enabled}
                        onChange={(e) => handleInputChange('cdn_mode_enabled', e.target.checked)}
                      />
                    </HStack>

                    {formData.cdn_mode_enabled && (
                      <VStack spacing={4} align="stretch">
                        <HStack justify="space-between">
                          <FormLabel mb={0}>启用CDN缓存</FormLabel>
                          <Switch
                            isChecked={formData.cdn_enabled}
                            onChange={(e) => handleInputChange('cdn_enabled', e.target.checked)}
                          />
                        </HStack>

                        {formData.cdn_enabled && (
                          <VStack spacing={4} align="stretch">
                            <Alert status="success" variant="subtle">
                              <AlertIcon />
                              <Box>
                                <Text fontWeight="bold" mb={1}>CDN缓存已启用</Text>
                                <Text fontSize="sm">
                                  系统将缓存静态资源，提升访问速度。建议配置合适的TTL时间。
                                </Text>
                              </Box>
                            </Alert>
                            
                            <FormControl>
                              <FormLabel>CDN预设</FormLabel>
                              <Input
                                value={formData.cdn_preset}
                                onChange={(e) => handleInputChange('cdn_preset', e.target.value)}
                                placeholder="default"
                              />
                              <Text fontSize="sm" color="gray.500" mt={1}>
                                缓存策略预设，可选：default, static, images
                              </Text>
                            </FormControl>
                            
                            <FormControl>
                              <FormLabel>CDN TTL (秒)</FormLabel>
                              <Input
                                type="number"
                                value={formData.cdn_ttl_seconds}
                                onChange={(e) => handleInputChange('cdn_ttl_seconds', parseInt(e.target.value))}
                                min="0"
                              />
                              <Text fontSize="sm" color="gray.500" mt={1}>
                                缓存时间，0表示使用全局设置
                              </Text>
                            </FormControl>
                          </VStack>
                        )}

                        <HStack justify="space-between">
                          <Box>
                            <FormLabel mb={0}>优化HTTP Host头部</FormLabel>
                            <Text fontSize="sm" color="gray.600">
                              解决防盗链问题
                            </Text>
                          </Box>
                          <Switch
                            isChecked={formData.optimize_host_header}
                            onChange={(e) => handleInputChange('optimize_host_header', e.target.checked)}
                          />
                        </HStack>
                        
                        {formData.optimize_host_header && (
                          <Alert status="warning">
                            <AlertIcon />
                            <Box>
                              <Text fontWeight="bold" mb={1}>Host头部优化已启用</Text>
                              <Text fontSize="sm">
                                系统将使用目标地址的域名作为HTTP Host头部，而不是浏览器发送的域名。
                                这有助于绕过某些防盗链检查，但可能影响某些依赖原始Host头部的应用。
                              </Text>
                            </Box>
                          </Alert>
                        )}
                      </VStack>
                    )}
                  </VStack>
                </Box>

                <Divider />

                {/* 访问控制 */}
                <SiteAccessControl
                  domain={formData.domain}
                  value={formData.access_control}
                  onChange={(next) => handleInputChange('access_control', next)}
                  adminPrefix={adminPrefix}
                  siteType="proxy"
                  isExistingSite
                  savedValue={savedAccessControl}
                  onSaved={(saved) => setSavedAccessControl(saved)}
                />

                <Divider />

                {/* 代理超时配置 */}
                <Box>
                  <Heading size="md" mb={4}>
                    <Icon as={FiClock} mr={2} />
                    代理超时配置
                  </Heading>
                  <VStack spacing={4}>
                    <SimpleGrid columns={{ base: 1, md: 2 }} spacing={4} w="full">
                      <FormControl>
                        <FormLabel>连接超时（秒）</FormLabel>
                        <Input
                          type="number"
                          value={formData.connect_timeout_sec}
                          onChange={(e) => handleInputChange('connect_timeout_sec', parseInt(e.target.value) || 30)}
                          placeholder="30"
                        />
                        <Text fontSize="sm" color="gray.500" mt={1}>
                          建立连接到上游服务器的超时时间
                        </Text>
                      </FormControl>

                      <FormControl>
                        <FormLabel>连接保持超时（秒）</FormLabel>
                        <Input
                          type="number"
                          value={formData.keep_alive_timeout_sec}
                          onChange={(e) => handleInputChange('keep_alive_timeout_sec', parseInt(e.target.value) || 30)}
                          placeholder="30"
                        />
                        <Text fontSize="sm" color="gray.500" mt={1}>
                          TCP连接保持活跃的超时时间
                        </Text>
                      </FormControl>

                      <FormControl>
                        <FormLabel>空闲连接超时（秒）</FormLabel>
                        <Input
                          type="number"
                          value={formData.idle_timeout_sec}
                          onChange={(e) => handleInputChange('idle_timeout_sec', parseInt(e.target.value) || 90)}
                          placeholder="90"
                        />
                        <Text fontSize="sm" color="gray.500" mt={1}>
                          空闲连接在连接池中的超时时间
                        </Text>
                      </FormControl>

                      <FormControl>
                        <FormLabel>TLS握手超时（秒）</FormLabel>
                        <Input
                          type="number"
                          value={formData.tls_handshake_timeout_sec}
                          onChange={(e) => handleInputChange('tls_handshake_timeout_sec', parseInt(e.target.value) || 10)}
                          placeholder="10"
                        />
                        <Text fontSize="sm" color="gray.500" mt={1}>
                          TLS/SSL握手过程的超时时间
                        </Text>
                      </FormControl>

                      <FormControl>
                        <FormLabel>Expect-Continue超时（秒）</FormLabel>
                        <Input
                          type="number"
                          value={formData.expect_continue_timeout_sec}
                          onChange={(e) => handleInputChange('expect_continue_timeout_sec', parseInt(e.target.value) || 1)}
                          placeholder="1"
                        />
                        <Text fontSize="sm" color="gray.500" mt={1}>
                          等待100-Continue响应的超时时间
                        </Text>
                      </FormControl>

                      <FormControl>
                        <FormLabel>健康检查超时（秒）</FormLabel>
                        <Input
                          type="number"
                          value={formData.health_check_timeout_sec}
                          onChange={(e) => handleInputChange('health_check_timeout_sec', parseInt(e.target.value) || 5)}
                          placeholder="5"
                        />
                        <Text fontSize="sm" color="gray.500" mt={1}>
                          测试上游服务器连接的超时时间
                        </Text>
                      </FormControl>
                    </SimpleGrid>
                  </VStack>
                </Box>

                {/* WebSocket优化配置 */}
                <Card>
                  <CardBody>
                    <WebSocketConfig
                      websocket_optimized={formData.websocket_optimized}
                      websocket_buffer_size={formData.websocket_buffer_size}
                      websocket_read_timeout={formData.websocket_read_timeout}
                      websocket_write_timeout={formData.websocket_write_timeout}
                      websocket_ping_interval={formData.websocket_ping_interval}
                      onFieldChange={handleInputChange}
                    />
                  </CardBody>
                </Card>

                {/* 性能监控配置 */}
                <Box>
                  <Heading size="md" mb={4} color="gray.700">
                    <Icon as={FiZap} mr={2} />
                    {t.proxy.performance_monitoring}
                  </Heading>
                  
                  <VStack spacing={4}>
                    <FormControl>
                      <HStack justify="space-between">
                        <Box>
                          <FormLabel mb={1}>{t.proxy.enable_tracing}</FormLabel>
                          <Text fontSize="sm" color="red.500">
                            {t.proxy.tracing_warning}
                          </Text>
                        </Box>
                        <Switch
                          isChecked={formData.enable_tracing}
                          onChange={(e) => handleInputChange('enable_tracing', e.target.checked)}
                          size="lg"
                          colorScheme="red"
                        />
                      </HStack>
                    </FormControl>

                    <FormControl>
                      <HStack justify="space-between">
                        <Box>
                          <FormLabel mb={1}>{t.proxy.enable_metrics}</FormLabel>
                          <Text fontSize="sm" color="orange.500">
                            {t.proxy.metrics_warning}
                          </Text>
                        </Box>
                        <Switch
                          isChecked={formData.enable_metrics}
                          onChange={(e) => handleInputChange('enable_metrics', e.target.checked)}
                          size="lg"
                          colorScheme="orange"
                        />
                      </HStack>
                    </FormControl>
                  </VStack>
                </Box>

                {/* 提交按钮 */}
                <HStack spacing={4} justify="flex-end">
                  <Button
                    variant="outline"
                    onClick={() => navigate(buildPath(adminPrefix, '/proxy'))}
                  >
                    取消
                  </Button>
                  <Button
                    type="submit"
                    colorScheme="blue"
                    leftIcon={<Icon as={FiSave} />}
                    isLoading={loading}
                    loadingText={t.common.saving}
                  >
                    保存更改
                  </Button>
                </HStack>
              </VStack>
            </form>
          </CardBody>
        </Card>
      </VStack>
    </Box>
  )
}

export default ProxyEdit
