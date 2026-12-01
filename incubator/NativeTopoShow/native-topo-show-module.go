package NativeTopoShow

import (
	MaoApi "MaoServerDiscovery/cmd/api"
	"MaoServerDiscovery/cmd/lib/MaoCommon"
	"MaoServerDiscovery/util"
	"time"
)

const (
	MODULE_NAME = "Native-Topology-module"
)

type NativeTopoModule struct {
	needShutdown     bool
	topoEventChannel chan *MaoApi.TopoEvent
}

func (n *NativeTopoModule) RequireShutdown() {
	n.needShutdown = true
}

func (n *NativeTopoModule) SendEvent(event *MaoApi.TopoEvent) {
	n.topoEventChannel <- event
}

func (n *NativeTopoModule) InitOnosTopoModule() bool {
	n.needShutdown = false
	n.topoEventChannel = make(chan *MaoApi.TopoEvent, 1024)

	n.loadConfig()

	n.configRestControlInterface()

	go n.topoEventLoop()
	return true
}

func (n *NativeTopoModule) loadConfig() {
	// TODO: 之前存储了在前端上要求固定的坐标，启动时读取出来
}

func (n *NativeTopoModule) configRestControlInterface() {
	restfulServer := MaoCommon.ServiceRegistryGetRestfulServerModule()
	if restfulServer == nil {
		util.MaoLogM(util.WARN, MODULE_NAME, "Fail to get RestfulServerModule, unable to register restful apis.")
		return
	}

	// TODO: 按需，参考OnosTopoModule
	// 1. 展示拓扑页面
	// 2. SSE通道处理
	// 3. 接收前端要求固定的服务和坐标
	// 4. 查看当前保存的所有服务及其坐标
	// 5. 允许删除残余数据：失效的服务及其坐标
}

func (n *NativeTopoModule) topoEventLoop() {
	kaInterval := time.Duration(1000) * time.Millisecond
	kaShutdownTimer := time.NewTimer(kaInterval)

	for {
		select {
		case event := <-n.topoEventChannel:
			util.MaoLogM(util.DEBUG, MODULE_NAME, "buffer len: %d", len(n.topoEventChannel))
			switch event.EventType {
			case MaoApi.SERVICE_UP:
				// todo
			case MaoApi.SERVICE_DOWN:
				// todo
			case MaoApi.SERVICE_DELETE:
				// todo
			}
		case <-kaShutdownTimer.C:
			if n.needShutdown {
				if len(n.topoEventChannel) != 0 {
					util.MaoLogM(util.WARN, MODULE_NAME, "Exiting, but the topoEventChannel is not empty, len: %d", len(n.topoEventChannel))
				}
				util.MaoLogM(util.INFO, MODULE_NAME, "Exit.")
				return
			}
			kaShutdownTimer.Reset(kaInterval)
		}
	}
}
