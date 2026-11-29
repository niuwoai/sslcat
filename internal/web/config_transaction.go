package web

import (
	"fmt"

	"github.com/xurenlu/sslcat/internal/config"
)

// configSnapshot 返回当前生效配置的深拷贝。
// 返回的副本不与运行中的配置共享任何切片、map 或指针，调用方可以随意读取，
// 也可以交给会就地修改配置的重载流程，都不会碰到正在服务请求的那一份。
func (s *Server) configSnapshot() *config.Config {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	snapshot, err := s.config.Clone()
	if err != nil {
		// Config 图只含值、切片、map 与指针，克隆失败说明结构里出现了无法拷贝的字段，
		// 继续用共享指针会让并发读写失去隔离，不如现在就暴露出来。
		panic(fmt.Sprintf("配置深拷贝失败: %v", err))
	}
	return snapshot
}

// updateConfig 以事务方式修改配置：闭包拿到当前配置的深拷贝，在副本上修改后返回。
// 闭包返回错误时不做任何改动；返回 nil 时先把副本写入磁盘，再按热重载流程生效。
// 写盘失败时内存中的配置保持原样。
//
// 闭包内不得再调用 updateConfig 或 configSnapshot，事务期间配置锁由本方法持有。
func (s *Server) updateConfig(edit func(*config.Config) error) error {
	return s.commitConfig(s.config.Clone, edit)
}

// commitEditedConfig 提交一份已经在外部改好的配置副本。
// 供那些把配置指针交给外部组件、由组件直接在副本上编辑的调用方使用（如 MCP 写工具）。
// edited 必须是深拷贝，不能是正在服务请求的那份配置。
func (s *Server) commitEditedConfig(edited *config.Config) error {
	return s.commitConfig(func() (*config.Config, error) { return edited, nil }, func(*config.Config) error { return nil })
}

// commitConfig 是配置事务的实现：baseline 给出待编辑的副本，edit 在副本上修改。
func (s *Server) commitConfig(baseline func() (*config.Config, error), edit func(*config.Config) error) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()

	candidate, err := baseline()
	if err != nil {
		return fmt.Errorf("复制当前配置失败: %w", err)
	}
	if err := edit(candidate); err != nil {
		return err
	}

	configFile := candidate.ConfigFile
	if configFile == "" {
		configFile = s.config.ConfigFile
		candidate.ConfigFile = configFile
	}
	if err := candidate.Save(configFile); err != nil {
		return fmt.Errorf("保存配置失败: %w", err)
	}

	// 文件监听按内容哈希判断变化，先刷新哈希，避免本次写入被当成外部修改再重载一次。
	if s.configWatcher != nil {
		if err := s.configWatcher.RefreshHash(); err != nil {
			s.log.Warnf("刷新配置文件哈希失败，文件监听可能重复重载本次写入: %v", err)
		}
	}

	// 组件重载可能把需要重启才生效的字段回退为旧值，因此生效的是它返回的配置，
	// 而不是提交的副本。
	active := candidate
	if s.reloadManager != nil {
		effective, err := s.reloadManager.ReloadEffective(s.config, candidate)
		if err != nil {
			return fmt.Errorf("配置已保存但热重载失败: %w", err)
		}
		if effective != nil {
			active = effective
		}
	}

	s.UpdateConfig(active)
	if s.configWatcher != nil {
		s.configWatcher.SetConfig(active)
	}
	return nil
}
