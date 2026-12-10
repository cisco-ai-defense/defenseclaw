package replicate

import (
	"encoding/json"
	schemas "github.com/maximhq/bifrost/core/schemas"
)

// parseReplicateError parses Replicate API error response
func parseReplicateError(body []byte, statusCode int) *schemas.BifrostError {
	var replicateErr ReplicateError
	if err := json.Unmarshal(body, &replicateErr); err == nil && replicateErr.Detail != "" {
		return &schemas.BifrostError{
			IsBifrostError: false,
			StatusCode:     &statusCode,
			Error: &schemas.ErrorField{
				Message: replicateErr.Detail,
			},
		}
	}

	// Fallback to generic error
	return &schemas.BifrostError{
		IsBifrostError: false,
		StatusCode:     &statusCode,
		Error: &schemas.ErrorField{
			Message: string(body),
		},
	}
}
