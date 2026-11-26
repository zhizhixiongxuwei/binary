package app

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

func uploadPartDeadline(c *gin.Context) {
	controller := http.NewResponseController(c.Writer)
	now := time.Now()
	_ = controller.SetReadDeadline(now.Add(2 * time.Minute))
	_ = controller.SetWriteDeadline(now.Add(150 * time.Second))
	c.Next()
}

func uploadCompletionDeadline(c *gin.Context) {
	_ = http.NewResponseController(c.Writer).SetWriteDeadline(time.Now().Add(5 * time.Minute))
	c.Next()
}
